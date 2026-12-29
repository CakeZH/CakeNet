package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/client/local"
)

// One tailnet-only entry. No target, name resolution, SSH credentials or
// command execution in this process. The destination lives in the desktop.
const sshEntry = 2222
const sshLimit = 6
const sshLifetime = 8 * time.Hour

var pipeTicket = regexp.MustCompile("^[a-f0-9]{32}$")

type sshSession struct {
	ctx        context.Context
	cancel     context.CancelFunc
	expires    time.Time
	q          request
	self, peer netip.Addr
	client     *local.Client
	entry      net.Listener
	broker     func(context.Context) (net.Conn, error)
	slots      chan struct{}
	closed     chan struct{}
	wg         sync.WaitGroup
	current    atomic.Int32
	mu         sync.Mutex
	issue      string
}

func (s *sshSession) end(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() == nil {
		s.issue = reason
		s.cancel()
	}
}
func (s *sshSession) note(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() == nil {
		s.issue = reason
	}
}
func (s *sshSession) status() result {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		issue := s.issue
		if s.ctx.Err() == context.DeadlineExceeded {
			issue = "expired"
		}
		return result{"active": false, "issue": issue}
	}
	return result{"active": true, "self": s.q.Self, "peer": s.q.Peer, "address": s.q.Address,
		"connections": s.current.Load(), "issue": s.issue}
}
func (m *service) stopSSH() {
	if s := m.ssh; s != nil {
		s.end("")
		<-s.closed
		m.ssh = nil
	}
}
func (m *service) startSSH(ctx context.Context, q request, broker func(context.Context) (net.Conn, error)) error {
	if !q.Enable || !pipeTicket.MatchString(q.Broker) || broker == nil || m.server == nil || m.client == nil ||
		(m.ssh != nil && m.ssh.ctx.Err() == nil) {
		return noPeer
	}
	m.stopSSH()
	self, peer, err := verifiedMac(ctx, m.client, q)
	if err != nil || ctx.Err() != nil {
		return noPeer
	}
	entry, err := m.server.Listen("tcp4", netip.AddrPortFrom(self, sshEntry).String())
	if err != nil {
		return noPeer
	}
	run, cancel := context.WithTimeout(context.Background(), sshLifetime)
	s := &sshSession{ctx: run, cancel: cancel, expires: time.Now().UTC().Add(sshLifetime), q: q, self: self, peer: peer, client: m.client, entry: entry, broker: broker,
		slots: make(chan struct{}, sshLimit), closed: make(chan struct{})}
	m.ssh = s
	s.wg.Add(2)
	go s.serve()
	go s.monitor()
	go func() {
		<-run.Done()
		entry.Close()
		s.wg.Wait()
		close(s.closed)
	}()
	return nil
}
func (s *sshSession) allowed(ctx context.Context) bool {
	// Context deadlines are monotonic. Also enforce the wall-clock limit
	// after suspend, before looking up a device or opening any data pipe.
	if !time.Now().UTC().Before(s.expires) {
		s.end("expired")
		return false
	}
	local, remote, e := verifiedMac(ctx, s.client, s.q)
	return e == nil && local == s.self && remote == s.peer && ctx.Err() == nil && s.ctx.Err() == nil
}
func (s *sshSession) monitor() {
	defer s.wg.Done()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
			ctx, cancel := context.WithTimeout(s.ctx, 4*time.Second)
			ok := s.allowed(ctx)
			cancel()
			if !ok {
				s.end("offline")
				return
			}
		}
	}
}
func (s *sshSession) serve() {
	defer s.wg.Done()
	for {
		c, e := s.entry.Accept()
		if e != nil {
			s.end("interrupted")
			return
		}
		src, a := netip.ParseAddrPort(c.RemoteAddr().String())
		dst, b := netip.ParseAddrPort(c.LocalAddr().String())
		if s.ctx.Err() != nil || a != nil || b != nil || src.Addr() != s.peer || dst != netip.AddrPortFrom(s.self, sshEntry) {
			c.Close()
			continue
		}
		select {
		case s.slots <- struct{}{}:
			s.wg.Add(1)
			go s.connect(c)
		default:
			c.Close()
		}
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
func (s *sshSession) connect(c net.Conn) {
	defer s.wg.Done()
	defer func() { <-s.slots }()
	defer c.Close()
	cancelClient := context.AfterFunc(s.ctx, func() { c.Close() })
	defer cancelClient()
	ctx, cancel := context.WithTimeout(s.ctx, 16*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if c.SetDeadline(deadline) != nil {
		return
	}
	cr := bufio.NewReaderSize(c, 512)
	clientID, e := sshBanner(cr)
	if e != nil {
		return
	}
	if !s.allowed(ctx) {
		s.end("offline")
		return
	}
	who, e := s.client.WhoIs(ctx, c.RemoteAddr().String())
	if e != nil || who == nil || who.Node == nil || who.Node.Expired || len(who.Node.Tags) != 0 ||
		string(who.Node.StableID) != s.q.Peer || int64(who.Node.User) != s.q.Owner || ctx.Err() != nil {
		return
	}
	server, e := s.broker(ctx)
	if e != nil {
		s.note("local")
		return
	}
	defer server.Close()
	cancelServer := context.AfterFunc(s.ctx, func() { server.Close() })
	defer cancelServer()
	if server.SetDeadline(deadline) != nil {
		s.note("local")
		return
	}
	sr := bufio.NewReaderSize(server, 512)
	serverID, e := sshBanner(sr)
	if e != nil {
		s.note("server")
		return
	}
	if !s.allowed(ctx) {
		s.end("offline")
		return
	}
	if _, e = server.Write(clientID); e != nil {
		s.note("server")
		return
	}
	if _, e = c.Write(serverID); e != nil {
		return
	}
	if server.SetDeadline(time.Time{}) != nil || c.SetDeadline(time.Time{}) != nil {
		return
	}
	cancel()
	s.note("")
	s.current.Add(1)
	defer s.current.Add(-1)
	done := make(chan struct{}, 2)
	copyOne := func(dst net.Conn, src io.Reader) { _, _ = io.Copy(dst, src); done <- struct{}{} }
	go copyOne(server, cr)
	go copyOne(c, sr)
	<-done
	c.Close()
	server.Close()
	<-done
}
