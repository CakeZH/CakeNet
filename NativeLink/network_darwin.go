package main

import (
	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/macproxy"
	"cakenet.local/link/internal/site"
	"cakenet.local/link/internal/trust"
	"context"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

var ethernet = regexp.MustCompile(`^en[0-9]{1,3}$`)

func nicOK(name string) bool { return ethernet.MatchString(name) }
func output(path string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	data, err := cmd.Output()
	if err != nil || len(data) > 1<<20 {
		return ""
	}
	return strings.TrimSpace(string(data))
}
func field(text, name string) string {
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
func resolvers(iface string) []string {
	return resolverIPs(output("/usr/sbin/scutil", "--dns"), iface)
}

// Require the original Wi-Fi/Ethernet route, never a VPN, a gateway,
// local address or DNS server. A subsequent network change revokes grants.
func routeTo(ip string, dns bool) (networkPath, error) {
	if !trust.PrivateIP(ip) {
		return networkPath{}, noPeer
	}
	if !dns {
		report := output("/usr/sbin/scutil", "--dns")
		if report == "" || slices.Contains(resolverIPs(report, ""), ip) {
			return networkPath{}, noPeer
		}
	}
	dst := output("/sbin/route", "-n", "get", "-inet", ip)
	base := output("/sbin/route", "-n", "get", "default")
	// More specific physical LAN routes still work without an override.
	// When our own split default covers a routed private service, require a
	// second, interface-scoped lookup on the same uplink before binding.
	physical := field(base, "interface")
	if nicOK(physical) && field(dst, "interface") != physical && !strings.Contains(dst, "REJECT") && !strings.Contains(dst, "BLACKHOLE") {
		if nic, err := net.InterfaceByName(physical); err == nil && macproxy.DeviceScope(physical, field(dst, "interface"), nic.Index) {
			dst = output("/sbin/route", "-n", "get", "-inet", "-ifscope", physical, ip)
		}
	}
	iface, gateway := field(dst, "interface"), field(base, "gateway")
	if !nicOK(iface) || iface != field(base, "interface") || gateway == "" || !dns && gateway == ip || strings.Contains(dst, "REJECT") || strings.Contains(dst, "BLACKHOLE") {
		return networkPath{}, noPeer
	}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return networkPath{}, noPeer
	}
	for _, ipnet := range own {
		p, e := netip.ParsePrefix(ipnet.String())
		if e == nil && p.Addr().String() == ip {
			return networkPath{}, noPeer
		}
	}
	nic, e := net.InterfaceByName(iface)
	if e != nil || nic.Flags&net.FlagUp == 0 {
		return networkPath{}, noPeer
	}
	addrs, _ := nic.Addrs()
	source := ""
	for _, v := range addrs {
		p, e := netip.ParsePrefix(v.String())
		if e != nil || !trust.PrivateIP(p.Addr().String()) || p.Bits() >= 31 {
			continue
		}
		if source != "" {
			return networkPath{}, noPeer
		}
		source = p.Addr().String()
		a := netip.MustParseAddr(ip)
		if p.Contains(a) {
			first := p.Masked().Addr()
			if a == first || !p.Contains(a.Next()) {
				return networkPath{}, noPeer
			}
		}
	}
	if source == "" {
		return networkPath{}, noPeer
	}
	return networkPath{source, iface, gateway, ip, field(dst, "gateway")}, nil
}
func (p networkPath) current() bool {
	now, err := routeTo(p.target, false)
	return err == nil && p == now
}
func (p networkPath) dial(ctx context.Context, port string) (net.Conn, error) {
	d := net.Dialer{Timeout: 7 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(p.source)}, Control: bindInterface(p.iface)}
	return d.DialContext(ctx, "tcp4", net.JoinHostPort(p.target, port))
}
func (m *service) resolver() (networkPath, error) {
	iface := field(output("/sbin/route", "-n", "get", "default"), "interface")
	if !nicOK(iface) {
		return networkPath{}, noPeer
	}
	for _, ns := range resolvers(iface) {
		path, e := routeTo(ns, true)
		if e == nil && path.iface == iface && path.source == m.cfg.Endpoint {
			return path, nil
		}
	}
	return networkPath{}, noPeer
}
func (p networkPath) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(c context.Context, network, address string) (net.Conn, error) {
		if c.Err() != nil || !slices.Contains(resolvers(p.iface), p.target) {
			return nil, noPeer
		}
		path, e := routeTo(p.target, true)
		if e != nil || path != p {
			return nil, noPeer
		}
		return p.dial(c, "53")
	}}
	return resolver.LookupNetIP(ctx, "ip4", name+".")
}
func (m *service) paths(q request) (link.Paths, *lease, error) {
	ip := m.cfg.Endpoint
	if !localLAN(ip) && m.cfg.Relay == "" {
		return link.Paths{}, nil, noPeer
	}
	return link.Paths{Listen: func(ctx context.Context) (net.Listener, error) {
		if !localLAN(ip) {
			return nil, noPeer
		}
		nics, e := net.Interfaces()
		if e != nil {
			return nil, noPeer
		}
		for _, nic := range nics {
			if !nicOK(nic.Name) || nic.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := nic.Addrs()
			for _, a := range addrs {
				p, e := netip.ParsePrefix(a.String())
				if e == nil && p.Addr().String() == ip {
					return (&net.ListenConfig{Control: bindInterface(nic.Name)}).Listen(ctx, "tcp4", trust.LANAddress(ip))
				}
			}
		}
		return nil, noPeer
	}}, nil, nil
}
func (m *service) platform(q request) (result, error) {
	switch q.Op {
	case "webStart", "resolve", "resolver":
		spec, e := site.Parse(q.Origin)
		if e != nil {
			return nil, noPeer
		}
		ip := q.Target
		if q.Op == "resolver" {
			m.approval = pathApproval{}
			if ip != "" || trust.PrivateIP(spec.Host) {
				return result{"ok": true, "dns": ""}, nil
			}
			path, err := m.resolver()
			if err != nil {
				return nil, noPeer
			}
			m.approval.ask("dns", spec.Origin(), path)
			return result{"ok": true, "dns": path.target}, nil
		}
		if q.Op == "resolve" && ip == "" {
			if trust.PrivateIP(spec.Host) {
				ip = spec.Host
			} else {
				path, err := m.resolver()
				if err != nil || !m.approval.take("dns", spec.Origin(), path) || q.Resolver != path.target {
					return nil, noPeer
				}
				ip, e = spec.Resolve(context.Background(), path.lookup)
				if e != nil {
					return nil, noPeer
				}
			}
		}
		if !spec.Permits(ip) {
			return nil, noPeer
		}
		route, e := routeTo(ip, false)
		if e != nil || route.source != m.cfg.Endpoint {
			return nil, noPeer
		}
		if q.Op == "resolve" {
			m.approval.ask("share", spec.Origin(), route)
			return result{"ok": true, "target": ip, "origin": spec.Origin()}, nil
		}
		if !m.approval.take("share", q.Origin, route) || !q.Enable || spec.Origin() != q.Origin {
			return nil, noPeer
		}
		l := newLease(8 * time.Hour)
		_, port, _ := net.SplitHostPort(spec.Address())
		id, e := m.publish("web", spec.Origin(), func(ctx context.Context) (net.Conn, error) {
			if !route.current() {
				l.close()
				return nil, noPeer
			}
			c, e := route.dial(ctx, port)
			if e == nil && !route.current() {
				c.Close()
				l.close()
				return nil, noPeer
			}
			return c, e
		}, l)
		if e != nil {
			return nil, e
		}
		go func() {
			t := time.NewTicker(6 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-l.ctx.Done():
					return
				case <-t.C:
					if !route.current() {
						l.close()
						return
					}
				}
			}
		}()
		return result{"ok": true, "id": id}, nil
	case "macStart":
		if !q.Enable {
			return nil, noPeer
		}
		id, e := m.publish("mac", "", func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp4", "127.0.0.1:22")
		}, newLease(8*time.Hour))
		return result{"ok": true, "id": id}, e
	case "sshStart":
		item, found := m.node.Find("ssh")
		if !q.Enable || !found || m.sshEntry != nil && m.sshEntry.ctx.Err() == nil {
			return nil, noPeer
		}
		ln, e := net.Listen("tcp4", "127.0.0.1:2222")
		if e != nil {
			return nil, e
		}
		l := newLease(8 * time.Hour)
		m.sshEntry = l
		m.sshID = item.ID
		context.AfterFunc(l.ctx, func() { ln.Close() })
		go acceptSSH(m.node, l, ln, item)
		return result{"ok": true}, nil
	}
	return nil, noPeer
}
func acceptSSH(n *link.Node, l *lease, ln net.Listener, item link.Item) {
	defer l.close()
	slots := make(chan struct{}, 6)
	for {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer c.Close()
				if !macSSHClient(c) {
					return
				}
				d, e := n.Open(l.ctx, item)
				if e != nil {
					return
				}
				bridge(l.ctx, c, d, c, d)
			}()
		default:
			c.Close()
		}
	}
}
