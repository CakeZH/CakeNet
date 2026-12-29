package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/tsnet"
)

// One loopback connection, no arbitrary ports or destinations. The Windows
// host checks the owning PID against the mstsc instance it just started before
// send/receive is permitted. NetstackDialTCP cannot fall back to the host LAN.
type desktopSession struct {
	pending  *net.TCPListener
	accepted *net.TCPConn
	active   net.Conn
	target   request
	expires  time.Time
}

func (d *desktopSession) stop() {
	if d.pending != nil {
		d.pending.Close()
	}
	if d.accepted != nil {
		d.accepted.Close()
	}
	if d.active != nil {
		d.active.Close()
	}
	*d = desktopSession{}
}
func (d *desktopSession) step(ctx context.Context, s *tsnet.Server, lc *local.Client, q request) (result, error) {
	if q.Op == "cancelDesktop" {
		d.stop()
		return result{"ok": true}, nil
	}
	if q.Op != "desktop" {
		if time.Now().After(d.expires) || d.target.Owner != q.Owner || d.target.Self != q.Self || d.target.Peer != q.Peer || d.target.Address != q.Address {
			d.stop()
			return nil, noPeer
		}
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	p, err := verify(st, q, false)
	if err != nil || p.OS != "windows" {
		return nil, noPeer
	}
	switch q.Op {
	case "desktop":
		d.stop()
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		d.pending = l
		d.target = q
		d.expires = time.Now().Add(20 * time.Second)
		l.SetDeadline(d.expires)
		time.AfterFunc(21*time.Second, func() { l.Close() })
		return result{"ok": true, "port": l.Addr().(*net.TCPAddr).Port}, nil
	case "accept":
		if d.pending == nil {
			return nil, noPeer
		}
		c, err := d.pending.AcceptTCP()
		d.pending.Close()
		d.pending = nil
		if err != nil {
			return nil, err
		}
		d.accepted = c
		return result{"ok": true, "source": c.RemoteAddr().(*net.TCPAddr).Port}, nil
	case "allow":
		if d.accepted == nil {
			return nil, noPeer
		}
		dial := s.Sys().Dialer.Get().NetstackDialTCP
		if dial == nil {
			return nil, noPeer
		}
		conn, err := dial(ctx, netip.AddrPortFrom(privateIP(p), 3389))
		if err != nil {
			d.stop()
			return nil, err
		}
		d.active = conn
		local := d.accepted
		d.accepted = nil
		bridge := func(to, from net.Conn) { defer from.Close(); defer to.Close(); io.Copy(to, from) }
		go bridge(local, conn)
		go bridge(conn, local)
		return result{"ok": true}, nil
	}
	return nil, noPeer
}
