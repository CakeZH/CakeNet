package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"cakenet.local/link/internal/link"
)

type lease struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func newLease(d time.Duration) *lease {
	ctx, done := context.WithCancel(context.Background())
	if d > 0 {
		timeout, stop := context.WithTimeout(ctx, d)
		context.AfterFunc(timeout, done)
		context.AfterFunc(ctx, stop)
		deadline := time.Now().UTC().Add(d)
		go func() {
			t := time.NewTicker(2 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if !time.Now().UTC().Before(deadline) {
						done()
						return
					}
				}
			}
		}()
	}
	return &lease{ctx, done}
}
func (l *lease) close() {
	if l != nil {
		l.cancel()
	}
}
func bridge(ctx context.Context, a, b net.Conn, ar, br io.Reader) {
	defer a.Close()
	defer b.Close()
	ch := make(chan struct{}, 2)
	pump := func(dst io.Writer, src io.Reader) { io.CopyBuffer(dst, src, make([]byte, 32<<10)); ch <- struct{}{} }
	go pump(a, br)
	go pump(b, ar)
	select {
	case <-ctx.Done():
	case <-ch:
	}
}

// RFC 4253 identification, deliberately limited to SSH-2.0. An SSH client
// sends this first. No arbitrary bytes from the caller reach a private host
// unless both ends identify as SSH. Authentication stays end-to-end on the Mac.
func sshBanner(r *bufio.Reader) ([]byte, error) {
	line, e := r.ReadSlice('\n')
	if e != nil || len(line) < 11 || len(line) > 255 || !bytes.HasPrefix(line, []byte("SSH-2.0-")) ||
		!bytes.HasSuffix(line, []byte("\r\n")) || line[8] == ' ' {
		return nil, noPeer
	}
	for _, b := range line[8 : len(line)-2] {
		if b < 32 || b > 126 {
			return nil, noPeer
		}
	}
	return bytes.Clone(line), nil
}

func serveSSH(ctx context.Context, c net.Conn, dial link.Dial) {
	limit, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()
	until, _ := limit.Deadline()
	if c.SetDeadline(until) != nil {
		return
	}
	cr := bufio.NewReaderSize(c, 512)
	client, e := sshBanner(cr)
	if e != nil || limit.Err() != nil {
		return
	}
	d, e := dial(limit)
	if e != nil {
		return
	}
	defer d.Close()
	stop := context.AfterFunc(ctx, func() { d.Close() })
	defer stop()
	if d.SetDeadline(until) != nil {
		return
	}
	sr := bufio.NewReaderSize(d, 512)
	server, e := sshBanner(sr)
	if e != nil || limit.Err() != nil {
		return
	}
	if _, e = d.Write(client); e != nil {
		return
	}
	if _, e = c.Write(server); e != nil {
		return
	}
	if c.SetDeadline(time.Time{}) != nil || d.SetDeadline(time.Time{}) != nil {
		return
	}
	bridge(ctx, c, d, cr, sr)
}

type orcaApp interface {
	alive() bool
	isClient(net.Conn) bool
	listener() (bool, bool)
	dial(context.Context) (net.Conn, error)
	close()
}
type orcaChannel struct {
	*lease
	app               orcaApp
	id                string
	mu                sync.RWMutex
	reason            string
	ready             atomic.Bool
	inbound, outbound atomic.Int32
	stopped           chan struct{}
}

func (r *orcaChannel) stop() {
	if r != nil {
		r.close()
		<-r.stopped
	}
}
func (r *orcaChannel) status(n *link.Node) result {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.ctx.Err() != nil {
		return result{"active": false, "issue": "closed"}
	}
	return result{"active": true, "shared": r.id != "", "ready": r.ready.Load(), "issue": r.reason,
		"fromMac": r.inbound.Load() > 0, "toMac": r.outbound.Load() > 0}
}
func (r *orcaChannel) handle(ctx context.Context, node *link.Node, c net.Conn, inbound bool) {
	defer c.Close()
	stop := context.AfterFunc(r.ctx, func() { c.Close() })
	defer stop()
	if !inbound {
		r.mu.RLock()
		allowed := r.ctx.Err() == nil && r.app.isClient(c)
		r.mu.RUnlock()
		if !allowed {
			return
		}
	}
	request, e := initialRequest(c, orcaLocal)
	if e != nil || r.ctx.Err() != nil {
		return
	}
	check, finish := context.WithTimeout(ctx, 10*time.Second)
	defer finish()
	var d net.Conn
	if inbound {
		r.mu.RLock()
		if r.ctx.Err() != nil {
			r.mu.RUnlock()
			return
		}
		d, e = r.app.dial(check)
		r.mu.RUnlock()
	} else {
		item, ok := node.Find("orca")
		if ok {
			d, e = node.Open(check, item)
		} else {
			e = noPeer
		}
	}
	if e != nil {
		r.mu.Lock()
		if inbound {
			r.reason = "local"
		} else {
			r.reason = "mac"
		}
		r.mu.Unlock()
		return
	}
	defer d.Close()
	closeOut := context.AfterFunc(r.ctx, func() { d.Close() })
	defer closeOut()
	reply, e := upgrade(c, d, request)
	if e != nil || check.Err() != nil {
		return
	}
	r.mu.Lock()
	r.reason = ""
	r.mu.Unlock()
	count := &r.outbound
	if inbound {
		count = &r.inbound
	}
	count.Add(1)
	defer count.Add(-1)
	bridge(ctx, c, d, request.reader, reply)
}
func startOrca(n *link.Node, app orcaApp, share bool) (*orcaChannel, error) {
	ln, e := net.Listen("tcp4", orcaLocal)
	if e != nil {
		app.close()
		return nil, e
	}
	r := &orcaChannel{lease: newLease(8 * time.Hour), app: app, stopped: make(chan struct{})}
	if share {
		r.id, e = n.Publish("orca", "", 8*time.Hour, func(ctx context.Context, c net.Conn) { r.handle(ctx, n, c, true) })
		if e != nil {
			ln.Close()
			r.close()
			app.close()
			return nil, e
		}
	}
	go func() {
		defer r.close()
		slots := make(chan struct{}, 24)
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() { defer func() { <-slots }(); r.handle(r.ctx, n, c, false) }()
			default:
				c.Close()
			}
		}
	}()
	go func() {
		defer close(r.stopped)
		defer r.close()
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		missing := 0
		for r.ctx.Err() == nil {
			select {
			case <-r.ctx.Done():
			case <-t.C:
				live, network := app.listener()
				if !live {
					missing++
				} else {
					missing = 0
				}
				if !app.alive() || missing >= 3 || r.ready.Swap(network) && !network && share {
					r.close()
				}
			}
		}
		ln.Close()
		if r.id != "" {
			n.Revoke(r.id)
		}
		r.mu.Lock()
		app.close()
		r.mu.Unlock()
	}()
	return r, nil
}
