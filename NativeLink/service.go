package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"cakenet.local/link/internal/librarysync"
	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/relay"
	"cakenet.local/link/internal/site"
	"cakenet.local/link/internal/trust"
)

type result map[string]any

var noPeer = errors.New("no paired device or service")
var pipeTicket = regexp.MustCompile(`^[a-f0-9]{32}$`)

type request struct {
	Op, Self, Peer, Address, Code, Origin, Target, ID, Broker, Policy, Resolver string
	Birth                                                                       int64
	Pid                                                                         uint32
	Enable                                                                      bool
	Library                                                                     *librarysync.Info `json:"library,omitempty"`
}
type service struct {
	importer librarysync.Importer
	transfer *librarysync.Session
	approval pathApproval
	dir      string
	cfg      settings
	active   bool
	listen   bool
	node     *link.Node
	network  *link.Network
	relay    *relay.Runner
	route    *lease
	grants   map[string]*lease
	entries  map[string]*site.Entry
	orca     *orcaChannel
	mac      *lease
	sshEntry *lease
	sshID    string
}

func lans() []string {
	out := []string{}
	nics, _ := net.Interfaces()
	for _, nic := range nics {
		if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 || !nicOK(nic.Name) {
			continue
		}
		addrs, _ := nic.Addrs()
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e != nil || !trust.PrivateIP(p.Addr().String()) || p.Bits() >= 31 {
				continue
			}
			out = append(out, p.Addr().String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
func localLAN(ip string) bool { return slices.Contains(lans(), ip) }
func (m *service) start() error {
	if m.active {
		return noPeer
	}
	cfg, e := load(m.dir)
	if e != nil {
		return e
	}
	m.cfg = cfg
	m.active = true
	m.grants = map[string]*lease{}
	m.entries = map[string]*site.Entry{}
	return nil
}
func (m *service) connect(q request) error {
	if !m.cfg.match(q) || m.node != nil || !m.cfg.valid() {
		return noPeer
	}
	node, e := link.New(m.cfg.Identity, m.cfg.Peer, m.listen)
	if e != nil {
		return noPeer
	}
	paths, lease, e := m.paths(q)
	if e != nil {
		node.Close()
		return noPeer
	}
	m.route = lease
	m.node = node
	if m.cfg.Relay != "" {
		pc, mac := trust.Fingerprint(m.cfg.Identity.Cert), trust.Fingerprint(m.cfg.Peer)
		if m.listen {
			pc, mac = mac, pc
		}
		snapshot, dir := m.cfg, m.dir
		m.relay = relay.New(snapshot.Relay, relay.Pair(pc, mac), m.listen, snapshot.Pending, func(id string) error {
			snapshot.Pending = id
			return snapshot.save(dir)
		})
		paths.Fallback = m.relay.Run
	}
	m.initTransfer(node)
	m.network = node.Network(paths)
	return nil
}
func (m *service) initTransfer(node *link.Node) {
	m.transfer = &librarysync.Session{}
	if m.listen && m.importer != nil {
		node.ReceiveLibrary(m.transfer.Handler(trust.Fingerprint(m.cfg.Peer), m.importer))
	}
}
func (m *service) stop() {
	m.disconnect()
	clear(m.cfg.Identity.Key)
	m.cfg = settings{}
	m.active = false
}
func (m *service) disconnect() {
	m.transfer.Close()
	m.transfer = nil
	m.approval = pathApproval{}
	for id, e := range m.entries {
		e.Close()
		delete(m.entries, id)
		endWindow(id)
	}
	m.sshEntry.close()
	m.sshEntry = nil
	m.sshID = ""
	m.mac.close()
	m.mac = nil
	m.orca.stop()
	m.orca = nil
	for id, l := range m.grants {
		m.revoke(id)
		l.close()
	}
	if m.node != nil {
		m.node.Close()
		m.node = nil
	}
	m.route.close()
	m.route = nil
	m.network.Stop()
	m.network = nil
	if m.relay != nil {
		m.cfg.Pending = m.relay.Pending()
		m.relay = nil
	}
}
func (m *service) revoke(id string) {
	if m.node != nil {
		m.node.Revoke(id)
	}
	m.grants[id].close()
	delete(m.grants, id)
}
func (m *service) publish(kind, origin string, dial link.Dial, l *lease) (string, error) {
	var handler link.Handler
	switch kind {
	case "web":
		s, e := site.Parse(origin)
		if e != nil || s.Origin() != origin {
			l.close()
			return "", noPeer
		}
		handler = s.Serve(dial)
	case "ssh", "mac":
		handler = func(ctx context.Context, c net.Conn) {
			serveSSH(ctx, c, dial)
		}
	default:
		l.close()
		return "", noPeer
	}
	if m.node == nil || l == nil || l.ctx.Err() != nil {
		l.close()
		return "", noPeer
	}
	id, e := m.node.Publish(kind, origin, 8*time.Hour, handler)
	if e != nil {
		l.close()
		return "", noPeer
	}
	node := m.node
	context.AfterFunc(l.ctx, func() { node.Revoke(id) })
	m.grants[id] = l
	return id, nil
}
func (m *service) openPage(id string, admit func(net.Conn) bool) (result, error) {
	if len(m.entries) >= 8 || m.entries[id] != nil {
		return nil, noPeer
	}
	n := m.node
	for _, item := range n.View().Remote {
		if item.ID != id || item.Kind != "web" {
			continue
		}
		spec, err := site.Parse(item.Origin)
		if err != nil || spec.Origin() != item.Origin {
			return nil, noPeer
		}
		entry, e := spec.Entry(context.Background(), func(ctx context.Context) (net.Conn, error) { return n.Open(ctx, item) }, admit)
		if e != nil {
			return nil, noPeer
		}
		if err := openWindow(id, item.Origin, entry.Address); err != nil {
			entry.Close()
			return nil, noPeer
		}
		m.entries[id] = entry
		return result{"ok": true, "local": entry.Address, "origin": spec.Origin()}, nil
	}
	return nil, noPeer
}
func (m *service) view() link.View {
	if m.node == nil {
		return link.View{Local: []link.Item{}, Remote: []link.Item{}}
	}
	v := m.node.View()
	v.Remote = slices.DeleteFunc(v.Remote, func(i link.Item) bool {
		if i.Kind != "web" {
			return false
		}
		s, e := site.Parse(i.Origin)
		return e != nil || s.Origin() != i.Origin
	})
	return v
}
func (m *service) status() result {
	v := m.view()
	if m.sshEntry != nil && (m.sshEntry.ctx.Err() != nil || v.Route != "" && !slices.ContainsFunc(v.Remote, func(i link.Item) bool { return i.ID == m.sshID && i.Kind == "ssh" })) {
		m.sshEntry.close()
		m.sshEntry = nil
		m.sshID = ""
	}
	for id, l := range m.grants {
		if l.ctx.Err() != nil || m.node.Active(id) < 0 {
			m.revoke(id)
		}
	}
	for id, e := range m.entries {
		if !e.Alive() || !windowAlive(id) || v.Route != "" && !slices.ContainsFunc(v.Remote, func(i link.Item) bool { return i.ID == id && i.Kind == "web" }) {
			e.Close()
			delete(m.entries, id)
			endWindow(id)
		}
	}
	windows := []string{}
	for id := range m.entries {
		windows = append(windows, id)
	}
	me, peer := m.cfg.Identity.Cert, m.cfg.Peer
	r := result{"ok": true, "self": trust.Fingerprint(me), "paired": m.cfg.paired(), "finger": trust.Display(me),
		"peer": trust.Fingerprint(peer), "remoteFinger": trust.Display(peer), "address": m.cfg.Endpoint,
		"connecting": m.node != nil, "view": v, "windows": windows,
		"macWaiting": m.mac != nil && m.mac.ctx.Err() == nil && v.Route == "", "sshListening": m.sshEntry != nil && m.sshEntry.ctx.Err() == nil}
	state := "off"
	if m.cfg.Relay != "" {
		state = "standby"
	}
	if m.cfg.Pending != "" {
		state = "cleanup"
	}
	if m.relay != nil {
		state = m.relay.Status()
	}
	if v.Route == "zrok" {
		state = "connected"
	}
	r["relay"] = state
	if progress := m.transfer.Status(); progress != nil {
		r["transfer"] = progress
	}
	if m.listen {
		r["interfaces"] = lans()
	}
	if m.orca != nil {
		r["orca"] = m.orca.status(m.node)
	}
	for _, item := range v.Local {
		if item.Kind == "ssh" {
			r["ssh"] = result{"active": true, "count": m.node.Active(item.ID), "issue": ""}
		}
	}
	return r
}
func (m *service) process(q request) (result, error) {
	ok := result{"ok": true}
	switch q.Op {
	case "probe":
		return result{"ok": true, "version": "1", "protocol": 2, "directOnly": false, "zrok": true, "orca": true, "ssh": true, "web": true, "running": m.active}, nil
	case "start":
		return ok, m.start()
	case "stop":
		m.stop()
		return ok, nil
	}
	if !m.active {
		return nil, noPeer
	}
	switch q.Op {
	case "status":
		return m.status(), nil
	case "card":
		card := trust.Card(m.cfg.Identity.Cert)
		if m.listen {
			if !localLAN(q.Address) {
				return nil, noPeer
			}
			card += "~" + q.Address
		}
		return result{"ok": true, "code": card, "finger": trust.Display(m.cfg.Identity.Cert)}, nil
	case "inspect", "pair":
		cfg, e := m.cfg.pair(q.Code, q.Address, m.listen)
		if e != nil {
			return nil, noPeer
		}
		if q.Op == "pair" {
			if !cfg.match(q) || q.Address != cfg.Endpoint || cfg.save(m.dir) != nil {
				return nil, noPeer
			}
			m.cfg = cfg
		}
		return result{"ok": true, "peer": trust.Fingerprint(cfg.Peer), "self": trust.Fingerprint(cfg.Identity.Cert), "address": cfg.Endpoint, "finger": trust.Display(cfg.Peer)}, nil
	case "connect":
		return ok, m.connect(q)
	case "relay":
		if m.node != nil || !m.cfg.match(q) || !q.Enable && q.Code != "" {
			return nil, noPeer
		}
		next := m.cfg
		next.Relay = relay.Token(q.Code)
		if q.Enable && next.Relay == "" {
			return result{"ok": false, "error": "请检查 zrok 账号令牌或完整启用命令。"}, nil
		}
		if next.Relay != m.cfg.Relay {
			next.Pending = ""
		}
		if next.save(m.dir) != nil {
			return nil, badState
		}
		m.cfg = next
		return ok, nil
	case "disconnect":
		m.disconnect()
		return ok, nil
	case "forget":
		if !m.cfg.match(q) {
			return nil, noPeer
		}
		m.disconnect()
		next := settings{Identity: m.cfg.Identity}
		if e := next.save(m.dir); e != nil {
			return nil, e
		}
		m.cfg = next
		return ok, nil
	case "address":
		if m.node != nil || !m.cfg.match(q) || !validAddress(q.Address) || m.listen && !localLAN(q.Address) {
			return nil, noPeer
		}
		next := m.cfg
		next.Endpoint = q.Address
		if next.save(m.dir) != nil {
			return nil, noPeer
		}
		m.cfg = next
		return ok, nil
	case "libraryCancel":
		if m.listen || !m.cfg.match(q) || !m.transfer.Cancel(q.ID) {
			return nil, noPeer
		}
		return ok, nil
	case "webClose":
		if e := m.entries[q.ID]; e != nil {
			e.Close()
			delete(m.entries, q.ID)
			endWindow(q.ID)
		}
		return ok, nil
	case "webStop":
		if m.node != nil {
			for _, i := range m.node.View().Local {
				if i.Kind == "web" && i.ID == q.ID {
					m.revoke(i.ID)
				}
			}
		}
		return ok, nil
	case "sshStop":
		m.sshEntry.close()
		m.sshEntry = nil
		m.sshID = ""
		if m.node != nil {
			for _, i := range m.node.View().Local {
				if i.Kind == "ssh" {
					m.revoke(i.ID)
				}
			}
		}
		return ok, nil
	case "macStop":
		m.mac.close()
		m.mac = nil
		if m.node != nil {
			for _, i := range m.node.View().Local {
				if i.Kind == "mac" {
					m.revoke(i.ID)
				}
			}
		}
		return ok, nil
	case "orcaStop":
		m.orca.stop()
		m.orca = nil
		return ok, nil
	}
	if m.node == nil || !m.cfg.match(q) || m.view().Route == "" {
		return nil, noPeer
	}
	switch q.Op {
	case "libraryAccept", "libraryDecline":
		if !m.listen || m.importer == nil || q.Op == "libraryAccept" && !q.Enable || !m.transfer.Decide(q.ID, q.Op == "libraryAccept") {
			return nil, noPeer
		}
		return ok, nil
	case "webOpen":
		return m.openPage(q.ID, func(c net.Conn) bool { return browserClient(q.ID, c) })
	case "ping":
		v := m.node.View()
		return result{"ok": true, "kind": v.Route, "ms": v.MS}, nil
	case "orcaStart":
		if m.orca != nil && m.orca.ctx.Err() == nil {
			return nil, noPeer
		}
		m.orca.stop()
		app, e := pinOrca(q.Pid, q.Birth)
		if e != nil {
			return result{"ok": true, "started": false, "reason": "app"}, nil
		}
		m.orca, e = startOrca(m.node, app, q.Enable)
		if e != nil {
			return result{"ok": true, "started": false, "reason": "busy"}, nil
		}
		return result{"ok": true, "started": true}, nil
	}
	return m.platform(q)
}
