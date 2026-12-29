package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/tsnet"
)

// One selected personal Mac, two independent directions. No destination
// addresses, executable names or ports can be supplied by a remote peer.
type orcaApp interface {
	alive() bool
	isClient(net.Conn) bool
	listener() (bool, bool)
	dial(context.Context) (net.Conn, error)
	close()
}

var errLocalBusy = errors.New("local entry is occupied")
var errMacInactive = errors.New("device changed")

type orcaSession struct {
	ctx      context.Context
	cancel   context.CancelFunc
	self     netip.Addr
	peer     netip.Addr
	q        request
	client   *local.Client
	server   *tsnet.Server
	app      orcaApp
	outgoing net.Listener
	incoming net.Listener
	wg       sync.WaitGroup
	stopped  chan struct{}
	pending  chan struct{}

	// Never hold the mutex during network calls, handle closure or waits.
	mu       sync.Mutex
	issue    string
	ready    atomic.Bool
	inbound  atomic.Int32
	outbound atomic.Int32
}

func (r *orcaSession) status() result {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return result{"active": false, "issue": r.issue}
	}
	return result{"active": true, "peer": r.q.Peer, "address": r.q.Address, "self": r.q.Self, "share": r.q.Enable,
		"ready": r.ready.Load(), "inbound": r.inbound.Load(), "outbound": r.outbound.Load(), "issue": r.issue}
}
func (r *orcaSession) note(issue string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() == nil {
		r.issue = issue
	}
}
func (r *orcaSession) end(issue string) {
	r.mu.Lock()
	if r.ctx.Err() == nil {
		r.issue = issue
		r.cancel()
	}
	r.mu.Unlock()
}
func (r *orcaSession) stop() {
	if r != nil {
		r.end("")
		<-r.stopped
	}
}
func (m *service) stopOrca() {
	m.orca.stop()
	m.orca = nil
}
func verifiedMac(ctx context.Context, lc *local.Client, q request) (netip.Addr, netip.Addr, error) {
	st, err := lc.Status(ctx)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, errMacInactive
	}
	p, err := verify(st, q, false)
	if err != nil || !(strings.EqualFold(p.OS, "macos") || strings.EqualFold(p.OS, "darwin")) {
		return netip.Addr{}, netip.Addr{}, errMacInactive
	}
	return privateIP(st.Self), privateIP(p), nil
}
func (r *orcaSession) allowed(ctx context.Context) bool {
	self, peer, err := verifiedMac(ctx, r.client, r.q)
	return err == nil && self == r.self && peer == r.peer && r.app.alive() && r.ctx.Err() == nil
}
func (r *orcaSession) accept(l net.Listener, inbound bool) {
	defer r.wg.Done()
	for {
		c, err := l.Accept()
		if err != nil {
			r.end("interrupted")
			return
		}
		if r.ctx.Err() != nil {
			c.Close()
			return
		}
		select {
		case r.pending <- struct{}{}:
			r.wg.Add(1)
			go r.connect(c, inbound)
		default:
			c.Close()
		}
	}
}
func (r *orcaSession) incomingAddress(c net.Conn) bool {
	remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil || remote.Addr() != r.peer || remote.Port() == 0 {
		return false
	}
	local, err := netip.ParseAddrPort(c.LocalAddr().String())
	return err == nil && local.Addr() == r.self && local.Port() == orcaPort
}
func (r *orcaSession) connect(c net.Conn, inbound bool) {
	defer r.wg.Done()
	defer func() { <-r.pending }()
	closeClient := context.AfterFunc(r.ctx, func() { c.Close() })
	defer closeClient()
	defer c.Close()
	ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return
	}
	expected := orcaLocal
	if inbound {
		if !r.q.Enable || !r.incomingAddress(c) {
			return
		}
		expected = netip.AddrPortFrom(r.self, orcaPort).String()
	} else if !r.app.isClient(c) {
		return
	}
	handshake, err := initialRequest(c, expected)
	if err != nil {
		return
	}
	if !r.allowed(ctx) {
		r.end("offline")
		return
	}
	var dst net.Conn
	if inbound {
		who, e := r.client.WhoIs(ctx, c.RemoteAddr().String())
		if e != nil || who == nil || who.Node == nil || string(who.Node.StableID) != r.q.Peer || int64(who.Node.User) != r.q.Owner || len(who.Node.Tags) != 0 || who.Node.Expired {
			return
		}
		dst, err = r.app.dial(ctx)
		if err != nil {
			r.note("local")
			return
		}
	} else {
		dial := r.server.Sys().Dialer.Get().NetstackDialTCP
		if dial == nil {
			r.end("interrupted")
			return
		}
		dst, err = dial(ctx, netip.AddrPortFrom(r.peer, orcaPort))
		if err != nil {
			r.note("mac")
			return
		}
	}
	closeServer := context.AfterFunc(r.ctx, func() { dst.Close() })
	defer closeServer()
	defer dst.Close()
	if ctx.Err() != nil || !r.app.alive() {
		return
	}
	reply, err := upgrade(c, dst, handshake)
	if err != nil {
		r.note("upgrade")
		return
	}
	count := &r.outbound
	if inbound {
		count = &r.inbound
	}
	count.Add(1)
	defer count.Add(-1)
	r.note("")
	cancel()
	copyOrca(c, dst, handshake.reader, reply)
}
func (r *orcaSession) monitor() {
	defer r.wg.Done()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	missing := 0
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-tick.C:
			if !r.app.alive() {
				r.end("closed")
				return
			}
			listening, network := r.app.listener()
			if !listening {
				missing++
			} else {
				missing = 0
			}
			if missing >= 3 {
				r.end("closed")
				return
			}
			if r.ready.Swap(network) && !network && r.q.Enable {
				r.end("disabled")
				return
			}
			ctx, cancel := context.WithTimeout(r.ctx, 4*time.Second)
			ok := r.allowed(ctx)
			cancel()
			if !ok {
				r.end("offline")
				return
			}
		}
	}
}
func (r *orcaSession) start() {
	r.wg.Add(2)
	if r.incoming != nil {
		r.wg.Add(1)
		go r.accept(r.incoming, true)
	}
	go r.accept(r.outgoing, false)
	go r.monitor()
	go func() {
		<-r.ctx.Done()
		r.outgoing.Close()
		if r.incoming != nil {
			r.incoming.Close()
		}
		r.wg.Wait()
		r.app.close()
		close(r.stopped)
	}()
}
func (m *service) startOrca(ctx context.Context, q request, app orcaApp, listen func() (net.Listener, error)) error {
	success := false
	defer func() {
		if !success {
			app.close()
		}
	}()
	if m.orca != nil {
		if m.orca.ctx.Err() == nil {
			return errOrca
		}
		m.stopOrca()
	}
	self, peer, err := verifiedMac(ctx, m.client, q)
	if err != nil {
		return err
	}
	listening, network := app.listener()
	if !listening || !app.alive() {
		return errOrca
	}
	outgoing, err := listen()
	if err != nil {
		return errLocalBusy
	}
	var incoming net.Listener
	if q.Enable {
		incoming, err = m.server.Listen("tcp4", netip.AddrPortFrom(self, orcaPort).String())
		if err != nil {
			outgoing.Close()
			return errOrca
		}
	}
	run, cancel := context.WithCancel(context.Background())
	r := &orcaSession{ctx: run, cancel: cancel, self: self, peer: peer, q: q, client: m.client, server: m.server, app: app,
		outgoing: outgoing, incoming: incoming, stopped: make(chan struct{}), pending: make(chan struct{}, 64)}
	r.ready.Store(network)
	m.orca = r
	r.start()
	success = true
	return nil
}
func orcaListener() (net.Listener, error) {
	return net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localOrcaPort})
}
func (m *service) orcaCommand(ctx context.Context, q request) result {
	response := result{"ok": true, "started": false, "reason": "app"}
	app, err := pinOrca(q.Pid, q.Birth)
	if err != nil {
		return response
	}
	err = m.startOrca(ctx, q, app, orcaListener)
	switch err {
	case nil:
		response["started"] = true
		delete(response, "reason")
	case errMacInactive:
		response["reason"] = "offline"
	case errLocalBusy:
		response["reason"] = "busy"
	default:
		response["reason"] = "unavailable"
	}
	return response
}
