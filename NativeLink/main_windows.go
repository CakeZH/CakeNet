package main

import (
	"bufio"
	"bytes"
	"cakenet.local/link/internal/librarysync"
	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/site"
	"cakenet.local/link/internal/trust"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"
)

func nicOK(string) bool { return true }

// The desktop holds one independently revocable pipe per approved route.
// Peer data never names a pipe, executable, address or privileged operation.
func broker(ticket string, duration time.Duration) (link.Dial, *lease, error) {
	pid := os.Getppid()
	if pid <= 0 || !pipeTicket.MatchString(ticket) {
		return nil, nil, noPeer
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	control, e := sshPipe(ctx, ticket, uint32(pid), 1)
	if e != nil {
		return nil, nil, noPeer
	}
	l := newLease(duration)
	context.AfterFunc(l.ctx, func() { control.Close() })
	go func() { defer l.close(); control.Read(make([]byte, 1)) }()
	dial := func(ctx context.Context) (net.Conn, error) {
		if l.ctx.Err() != nil {
			return nil, noPeer
		}
		limit, stop := context.WithTimeout(ctx, 4*time.Second)
		defer stop()
		return sshPipe(limit, ticket, uint32(pid), 2)
	}
	return dial, l, nil
}
func (m *service) paths(q request) (link.Paths, *lease, error) {
	if q.Policy != "local" && q.Policy != "selective" {
		return link.Paths{}, nil, noPeer
	}
	ip := m.cfg.Endpoint
	if trust.PrivateIP(ip) {
		if m.cfg.Relay != "" && q.Broker == "" {
			return link.Paths{}, nil, nil
		}
		dial, l, e := broker(q.Broker, 0)
		if e != nil {
			return link.Paths{}, nil, e
		}
		return link.Paths{Direct: dial}, l, nil
	}
	if !validAddress(ip) || q.Broker != "" {
		return link.Paths{}, nil, noPeer
	}
	addr := trust.LANAddress(ip)
	return link.Paths{Direct: func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: 7 * time.Second}).DialContext(ctx, "tcp4", addr)
	}}, nil, nil
}
func (m *service) platform(q request) (result, error) {
	switch q.Op {
	case "librarySend":
		if !q.Enable || m.listen || m.transfer == nil || q.Library == nil || !q.Library.Valid() {
			return nil, noPeer
		}
		source, l, e := broker(q.Broker, librarysync.Lifetime+librarysync.Processing+10*time.Second)
		if e != nil {
			return nil, e
		}
		if !m.transfer.Send(l.ctx, *q.Library, m.node.OpenLibrary, source, l.close) {
			l.close()
			return nil, noPeer
		}
		return result{"ok": true}, nil
	case "webBind":
		if m.entries[q.ID] == nil || !bindBrowser(q.ID, q.Pid, q.Birth) {
			return nil, noPeer
		}
		return result{"ok": true}, nil
	case "webStart", "sshStart":
		if !q.Enable {
			return nil, noPeer
		}
		kind := "ssh"
		if q.Op == "webStart" {
			s, e := site.Parse(q.Origin)
			if e != nil || s.Origin() != q.Origin || !s.Permits(q.Target) {
				return nil, noPeer
			}
			kind = "web"
		} else if q.Origin != "" {
			return nil, noPeer
		}
		dial, l, e := broker(q.Broker, 8*time.Hour)
		if e != nil {
			return nil, e
		}
		id, e := m.publish(kind, q.Origin, dial, l)
		if e != nil {
			return nil, e
		}
		return result{"ok": true, "id": id, "port": 2222}, nil
	case "macStart":
		item, ok := m.node.Find("mac")
		if !ok || !q.Enable || m.mac != nil && m.mac.ctx.Err() == nil {
			return nil, noPeer
		}
		dial, l, e := broker(q.Broker, 8*time.Hour)
		if e != nil {
			return nil, e
		}
		ctx, stop := context.WithTimeout(l.ctx, 9*time.Second)
		defer stop()
		c, e := dial(ctx)
		if e != nil {
			l.close()
			return nil, e
		}
		d, e := m.node.Open(ctx, item)
		if e != nil {
			c.Close()
			l.close()
			return nil, e
		}
		m.mac = l
		go func() { defer l.close(); bridge(l.ctx, c, d, c, d) }()
		return result{"ok": true}, nil
	}
	return nil, noPeer
}

func (m *service) serve(in io.Reader, out io.Writer) {
	defer m.stop()
	read := bufio.NewReaderSize(in, 16384)
	enc := json.NewEncoder(out)
	for {
		line, e := read.ReadSlice('\n')
		if e != nil {
			return
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		var q request
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
			return
		}
		r, e := m.process(q)
		if e != nil {
			r = result{"ok": false}
		}
		if enc.Encode(r) != nil || q.Op == "stop" {
			return
		}
	}
}
func main() {
	if len(os.Args) != 2 || os.Args[1] != "--private-link" {
		return
	}
	log.SetOutput(io.Discard)
	dir, e := os.Getwd()
	if e != nil || !filepath.IsAbs(dir) {
		return
	}
	m := service{dir: dir}
	m.serve(os.Stdin, os.Stdout)
}
