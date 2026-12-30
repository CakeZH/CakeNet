// Package link connects one pinned pair. Persistent service discovery exposes
// only ephemeral IDs. A Windows library offer has a separate one-shot stream,
// never an advertised service or a general file or address request.
package link

import (
	"bytes"
	"cakenet.local/link/internal/trust"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"github.com/xtaci/smux"
	"io"
	"net"
	"regexp"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

var Err = errors.New("service unavailable")

type Handler func(context.Context, net.Conn)
type Item struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Origin string `json:"origin,omitempty"`
}
type grant struct {
	item   Item
	ctx    context.Context
	revoke context.CancelFunc
	handle Handler
	until  time.Time
	active atomic.Int32
}

// A monotonic timeout and an absolute expiry are both enforced. Some
// platforms pause the monotonic clock while the computer sleeps.
func (g *grant) valid() bool {
	return g != nil && g.ctx.Err() == nil && time.Now().UTC().Before(g.until)
}

type session struct {
	kind    string
	mux     *smux.Session
	ctx     context.Context
	close   context.CancelFunc
	offers  []Item
	checked time.Time
	latency int
}
type Node struct {
	mu            sync.Mutex
	ctx           context.Context
	cancel        context.CancelFunc
	tls           *tls.Config
	server        bool
	grants        map[string]*grant
	routes        map[string]*session
	slots         chan struct{}
	library       Handler
	libraryActive bool
}
type View struct {
	Route  string `json:"route"`
	MS     int    `json:"ms"`
	Local  []Item `json:"local"`
	Remote []Item `json:"remote"`
}

func New(id trust.Identity, peer []byte, server bool) (*Node, error) {
	cfg, err := trust.Config(id, peer, server)
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(context.Background())
	return &Node{ctx: ctx, cancel: stop, tls: cfg, server: server, grants: make(map[string]*grant), routes: make(map[string]*session), slots: make(chan struct{}, 96)}, nil
}
func (n *Node) Close() {
	n.cancel()
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, g := range n.grants {
		g.revoke()
	}
	clear(n.grants)
	for _, s := range n.routes {
		s.close()
	}
	clear(n.routes)
}

var idPattern = regexp.MustCompile(`^[A-Z2-7]{26,64}$`)

func (i Item) Valid() bool {
	if !idPattern.MatchString(i.ID) {
		return false
	}
	switch i.Kind {
	case "web":
		return len(i.Origin) > 0 && len(i.Origin) <= 320
	case "ssh", "mac", "orca":
		return i.Origin == ""
	}
	return false
}
func (n *Node) Publish(kind, origin string, duration time.Duration, handler Handler) (string, error) {
	item := Item{ID: rand.Text(), Kind: kind, Origin: origin}
	if !item.Valid() || handler == nil || duration <= 0 || duration > 8*time.Hour {
		return "", Err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ctx.Err() != nil || len(n.grants) >= 12 {
		return "", Err
	}
	count := 0
	for _, g := range n.grants {
		if g.item.Kind == kind {
			count++
		}
		if g.item.Kind == kind && g.item.Origin == origin {
			return "", Err
		}
	}
	if kind == "web" && count >= 8 {
		return "", Err
	}
	ctx, cancel := context.WithTimeout(n.ctx, duration)
	n.grants[item.ID] = &grant{item: item, ctx: ctx, revoke: cancel, handle: handler, until: time.Now().UTC().Add(duration)}
	context.AfterFunc(ctx, func() { n.Revoke(item.ID) })
	return item.ID, nil
}
func (n *Node) Revoke(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if g := n.grants[id]; g != nil {
		delete(n.grants, id)
		g.revoke()
	}
}
func (n *Node) Active(id string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	if g := n.grants[id]; g.valid() {
		return int(g.active.Load())
	}
	return -1
}
func (n *Node) local() []Item {
	out := []Item{}
	for _, g := range n.grants {
		if g.valid() {
			out = append(out, g.item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind+out[i].Origin < out[j].Kind+out[j].Origin })
	return out
}
func (n *Node) pick() *session {
	// Prefer direct for new streams. Existing streams keep their original
	// authenticated session and are never replayed during a path change.
	for _, kind := range []string{"direct", "zrok"} {
		if s := n.routes[kind]; s != nil && !s.mux.IsClosed() && s.ctx.Err() == nil && time.Since(s.checked) < 15*time.Second {
			return s
		}
	}
	return nil
}
func (n *Node) View() View {
	n.mu.Lock()
	defer n.mu.Unlock()
	v := View{Local: n.local(), Remote: []Item{}}
	if s := n.pick(); s != nil {
		v.Route = s.kind
		v.MS = s.latency
		v.Remote = append(v.Remote, s.offers...)
	}
	return v
}
func (n *Node) Find(kind string) (Item, bool) {
	for _, i := range n.View().Remote {
		if i.Kind == kind {
			return i, true
		}
	}
	return Item{}, false
}

type frame struct {
	Op       string `json:"op"`
	ID       string `json:"id,omitempty"`
	Services []Item `json:"services,omitempty"`
}

func send(c io.Writer, f frame) error {
	b, e := json.Marshal(f)
	if e != nil || len(b) > 8192 {
		return Err
	}
	_, e = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return e
}
func recv(c io.Reader) (frame, error) {
	var size [2]byte
	var f frame
	if _, e := io.ReadFull(c, size[:]); e != nil {
		return f, Err
	}
	count := binary.BigEndian.Uint16(size[:])
	if count == 0 || count > 8192 {
		return f, Err
	}
	b := make([]byte, count)
	if _, e := io.ReadFull(c, b); e != nil {
		return f, Err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil || d.Decode(new(any)) != io.EOF {
		return frame{}, Err
	}
	return f, nil
}
func (n *Node) incoming(s *session, c *smux.Stream) {
	defer c.Close()
	defer func() { <-n.slots }()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	req, e := recv(c)
	if e != nil || s.ctx.Err() != nil || len(req.Services) > 0 {
		return
	}
	if req.Op == "library-1" && req.ID == "" {
		n.offer(s, c)
		return
	}
	n.mu.Lock()
	if req.Op == "list" && req.ID == "" {
		local := n.local()
		n.mu.Unlock()
		send(c, frame{Op: "services", Services: local})
		return
	}
	g := n.grants[req.ID]
	n.mu.Unlock()
	if req.Op != "open" || !g.valid() {
		send(c, frame{Op: "refused"})
		return
	}
	if g.active.Add(1) > 32 {
		g.active.Add(-1)
		return
	}
	defer g.active.Add(-1)
	ctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	closeOnRevoke := context.AfterFunc(ctx, func() { c.Close() })
	defer closeOnRevoke()
	if send(c, frame{Op: "ready"}) != nil || ctx.Err() != nil || !g.valid() {
		return
	}
	c.SetDeadline(time.Time{})
	g.handle(ctx, c)
}
func (s *session) request(ctx context.Context, q frame) (*smux.Stream, frame, error) {
	if ctx.Err() != nil || s.ctx.Err() != nil || s.mux.NumStreams() >= 128 {
		return nil, frame{}, Err
	}
	c, e := s.mux.OpenStream()
	if e != nil {
		return nil, frame{}, Err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if send(c, q) != nil {
		c.Close()
		return nil, frame{}, Err
	}
	r, e := recv(c)
	if e != nil || ctx.Err() != nil || s.ctx.Err() != nil {
		c.Close()
		return nil, frame{}, Err
	}
	c.SetDeadline(time.Time{})
	return c, r, nil
}

// An open is never silently retried after a write. In particular the
// transport cannot replay a login form or any other non-idempotent request.
func (n *Node) Open(ctx context.Context, service Item) (net.Conn, error) {
	n.mu.Lock()
	s := n.pick()
	approved := s != nil && slices.Contains(s.offers, service)
	n.mu.Unlock()
	if !approved || !service.Valid() {
		return nil, Err
	}
	c, r, e := s.request(ctx, frame{Op: "open", ID: service.ID})
	if e != nil {
		return nil, Err
	}
	if r.Op != "ready" {
		c.Close()
		return nil, Err
	}
	return c, nil
}
func (n *Node) check(s *session) error {
	t := time.Now()
	c, f, e := s.request(s.ctx, frame{Op: "list"})
	if e != nil {
		return e
	}
	c.Close()
	if f.Op != "services" || len(f.Services) > 12 {
		return Err
	}
	seen := map[string]bool{}
	for _, service := range f.Services {
		if !service.Valid() || seen[service.ID] {
			return Err
		}
		seen[service.ID] = true
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	s.offers = f.Services
	s.latency = max(1, int(time.Since(t).Milliseconds()))
	s.checked = time.Now()
	return nil
}
func (n *Node) Present(kind string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.routes[kind]
	return s != nil && s.ctx.Err() == nil && !s.mux.IsClosed() && time.Since(s.checked) < 15*time.Second
}

// Attach authenticates both transports with the same pinned pair.
func (n *Node) Attach(ctx context.Context, raw net.Conn, kind string) error {
	defer raw.Close()
	if kind != "direct" && kind != "zrok" {
		return Err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(n.ctx, cancel)
	defer stop()
	unplug := context.AfterFunc(ctx, func() { raw.Close() })
	defer unplug()
	tc, e := trust.Handshake(ctx, raw, n.tls, n.server)
	if e != nil {
		return Err
	}
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 5 * time.Second
	cfg.KeepAliveTimeout = 20 * time.Second
	cfg.MaxReceiveBuffer = 8 << 20
	cfg.MaxStreamBuffer = 512 << 10
	fn := smux.Client
	if n.server {
		fn = smux.Server
	}
	mux, e := fn(tc, cfg)
	if e != nil {
		return e
	}
	s := &session{kind: kind, mux: mux, ctx: ctx, close: cancel}
	defer mux.Close()
	go func() {
		defer cancel()
		for {
			c, e := mux.AcceptStream()
			if e != nil {
				return
			}
			select {
			case n.slots <- struct{}{}:
				go n.incoming(s, c)
			default:
				c.Close()
			}
		}
	}()
	if n.check(s) != nil {
		return Err
	}
	n.mu.Lock()
	if ctx.Err() != nil || n.ctx.Err() != nil {
		n.mu.Unlock()
		return Err
	}
	old := n.routes[kind]
	n.routes[kind] = s
	n.mu.Unlock()
	if old != nil {
		old.close()
	}
	defer func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.routes[kind] == s {
			delete(n.routes, kind)
		}
	}()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-mux.CloseChan():
			return nil
		case <-tick.C:
			if n.check(s) != nil {
				return Err
			}
		}
	}
}
