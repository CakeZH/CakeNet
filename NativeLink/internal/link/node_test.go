package link

import (
	"bytes"
	"cakenet.local/link/internal/trust"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func id(t *testing.T) trust.Identity {
	t.Helper()
	i, e := trust.New(trust.Device)
	if e != nil {
		t.Fatal(e)
	}
	return i
}
func pair(t *testing.T) (*Node, *Node) {
	t.Helper()
	a, b := id(t), id(t)
	x, e := New(a, b.Cert, false)
	if e != nil {
		t.Fatal(e)
	}
	y, e := New(b, a.Cert, true)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(x.Close)
	t.Cleanup(y.Close)
	return x, y
}
func wait(t *testing.T, when func() bool) {
	t.Helper()
	until := time.Now().Add(6 * time.Second)
	for !when() {
		if time.Now().After(until) {
			t.Fatal("not ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func wire(t *testing.T, x, y *Node) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	left, e := net.Dial("tcp4", ln.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	right, e := ln.Accept()
	if e != nil {
		t.Fatal(e)
	}
	go x.Attach(ctx, left, "direct")
	go y.Attach(ctx, right, "direct")
	wait(t, func() bool { return x.Present("direct") && y.Present("direct") })
	return cancel
}
func echo(_ context.Context, c net.Conn) { io.Copy(c, c) }
func transfer(t *testing.T, x *Node, kind string) net.Conn {
	t.Helper()
	service, ok := x.Find(kind)
	if !ok {
		t.Fatal("no service")
	}
	c, e := x.Open(t.Context(), service)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(3 * time.Second))
	payload := bytes.Repeat([]byte("simulated"), 1024)
	if _, e = c.Write(payload); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, len(payload))
	if _, e = io.ReadFull(c, buf); e != nil || !bytes.Equal(payload, buf) {
		t.Fatal("payload", e)
	}
	return c
}
func TestOnlyPinnedPeer(t *testing.T) {
	a, b, other := id(t), id(t), id(t)
	raw, e := trust.ReadCard(trust.Card(a.Cert))
	if e != nil || !bytes.Equal(raw, a.Cert) {
		t.Fatal("identity")
	}
	for _, bad := range []string{"", "CN1.XXX", trust.Card(a.Cert) + " ", trust.Card(a.Key)} {
		if _, e := trust.ReadCard(bad); e == nil {
			t.Fatal("bad pairing code accepted")
		}
	}
	if _, e := New(a, a.Cert, false); e == nil {
		t.Fatal("self")
	}
	if _, e := (trust.Identity{Key: a.Key, Cert: b.Cert}).TLS(trust.Device); e == nil {
		t.Fatal("key")
	}
	x, _ := New(a, b.Cert, true)
	defer x.Close()
	y, _ := New(other, a.Cert, false)
	defer y.Close()
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	l, r := net.Pipe()
	done := make(chan error, 2)
	go func() { done <- x.Attach(ctx, l, "direct") }()
	go func() { done <- y.Attach(ctx, r, "direct") }()
	if <-done == nil || <-done == nil || x.View().Route != "" || y.View().Route != "" {
		t.Fatal("third device accepted")
	}
}
func TestBothDirectionsRevokeWhileInUse(t *testing.T) {
	x, y := pair(t)
	id, e := x.Publish("web", "https://one.test", time.Hour, echo)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = y.Publish("web", "https://two.test", time.Hour, echo); e != nil {
		t.Fatal(e)
	}
	wire(t, x, y)
	c, d := transfer(t, x, "web"), transfer(t, y, "web")
	q, _ := x.Find("web")
	q.Origin = "https://different.test"
	if _, e = x.Open(t.Context(), q); e == nil {
		t.Fatal("changed service")
	}
	before, _ := y.Find("web")
	x.Revoke(id)
	if _, e = y.Open(t.Context(), before); e == nil {
		t.Fatal("replayed service")
	}
	if _, e = d.Read(make([]byte, 1)); e != io.EOF {
		t.Fatal("revoke did not end existing connection", e)
	}
	if _, e = c.Write([]byte{'k'}); e != nil {
		t.Fatal(e)
	}
	var buf [1]byte
	if _, e = io.ReadFull(c, buf[:]); e != nil || buf[0] != 'k' {
		t.Fatal("other direction interrupted")
	}
}
func TestReconnectPreservesUnexpiredGrants(t *testing.T) {
	x, y := pair(t)
	_, e := x.Publish("ssh", "", time.Minute, echo)
	if e != nil {
		t.Fatal(e)
	}
	id, e := x.Publish("web", "https://one.test", 250*time.Millisecond, echo)
	if e != nil {
		t.Fatal(e)
	}
	disconnect := wire(t, x, y)
	transfer(t, y, "ssh")
	disconnect()
	wait(t, func() bool { return y.View().Route == "" && x.View().Route == "" && x.Active(id) == -1 })
	wire(t, x, y)
	transfer(t, y, "ssh")
	if _, ok := y.Find("web"); ok {
		t.Fatal("expired service came back")
	}
}
func TestBackoffRecoversWithoutAnyOtherEndpoint(t *testing.T) {
	x, y := pair(t)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	var d net.Dialer
	client := x.Network(Paths{Direct: func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, "tcp4", ln.Addr().String()) }})
	defer client.Stop()
	for range 3 {
		ln.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		right, e := ln.Accept()
		if e != nil {
			t.Fatal(e)
		}
		ctx, stop := context.WithCancel(t.Context())
		go y.Attach(ctx, right, "direct")
		wait(t, func() bool { return x.Present("direct") && y.Present("direct") })
		stop()
		wait(t, func() bool { return !x.Present("direct") && !y.Present("direct") })
	}
}

func TestSleepPastExpiry(t *testing.T) {
	x, y := pair(t)
	id, err := x.Publish("web", "https://intranet.test", 8*time.Hour, echo)
	if err != nil {
		t.Fatal(err)
	}
	wire(t, x, y)
	item, ok := y.Find("web")
	if !ok {
		t.Fatal("site missing")
	}
	// Model a machine waking up with the monotonic timer still running.
	x.mu.Lock()
	g := x.grants[id]
	g.until = time.Now().UTC().Add(-time.Second)
	x.mu.Unlock()
	if g.ctx.Err() != nil || x.Active(id) != -1 || len(x.View().Local) != 0 {
		t.Fatal("expired grant still active")
	}
	if c, e := y.Open(t.Context(), item); e == nil {
		c.Close()
		t.Fatal("stale remote listing reopened an expired site")
	}
}
func TestServiceLimits(t *testing.T) {
	x, _ := pair(t)
	for _, d := range []time.Duration{-1, 0, 8*time.Hour + 1} {
		if _, e := x.Publish("web", "https://one.test", d, echo); e == nil {
			t.Fatal("invalid lease")
		}
	}
	for _, name := range []string{"one", "two", "three", "four", "five", "six", "seven", "eight"} {
		if _, e := x.Publish("web", "https://"+name+".test", time.Hour, echo); e != nil {
			t.Fatal("site grant", e)
		}
	}
	if _, e := x.Publish("web", "https://ninth.test", time.Hour, echo); e == nil {
		t.Fatal("extra site")
	}
	if _, e := x.Publish("ssh", "", time.Hour, echo); e != nil {
		t.Fatal("unrelated service", e)
	}
	if _, e := x.Publish("ssh", "", time.Hour, echo); e == nil {
		t.Fatal("duplicate grant")
	}
}
