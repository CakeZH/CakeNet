package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"cakenet.local/link/internal/librarysync"
	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/macproxy"
	"cakenet.local/link/internal/site"
	"cakenet.local/link/internal/trust"
)

// Exercise the embedded Mac panel, the real local session and pinned peer
// exchange in a browser on the build machine. All network endpoints are
// randomly assigned loopback listeners. No live identity participates.
func TestPanelBrowser(t *testing.T) {
	if os.Getenv("CAKENET_TEST_LOCAL_PANEL") != "1" {
		t.Skip("run via work/tools/check-macos.cjs")
	}
	m := service{dir: t.TempDir()}
	if e := m.start(); e != nil {
		t.Fatal(e)
	}
	defer m.stop()
	b, e := trust.New(trust.Device)
	if e != nil {
		t.Fatal(e)
	}
	other, e := link.New(b, m.cfg.Identity.Cert, false)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "portal.test" {
			t.Error("unexpected authority")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			io.WriteString(w, `<form method="post" action="/login"><input name="sample"><button>Sign in</button></form>`)
		case "/login":
			if r.Method != "POST" || r.FormValue("sample") != "fixture" {
				w.WriteHeader(403)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "fixture", Value: "ok", HttpOnly: true, Path: "/", SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/account", 303)
		case "/account":
			v, e := r.Cookie("fixture")
			if e != nil || v.Value != "ok" {
				http.Error(w, "No session", 401)
				return
			}
			io.WriteString(w, `<p>Session approved</p><a href="http://other.test/">Offsite</a>`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer backend.Close()
	l := fixtureListener(t)
	dial := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", backend.Listener.Addr().String())
	}
	web, _ := site.Parse("http://portal.test")
	_, e = other.Publish("web", web.Origin(), time.Minute, web.Serve(dial))
	if e != nil {
		t.Fatal(e)
	}
	_, e = other.Publish("ssh", "", time.Minute, func(context.Context, net.Conn) {})
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	panel := dashboard{host: l.Addr().String(), quit: func() { close(done) }}
	power, err := macproxy.BrowserFixture(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer power.Close()
	panel.network = func(input []byte) map[string]any { return power.Handle(input, m.disconnect) }
	if e = panel.loadAssets(); e != nil {
		t.Fatal(e)
	}
	const ip = "192.168.11.50"
	var offered bool
	m.importer = power
	panel.process = func(q request) (result, error) {
		if (q.Op == "connect" || q.Op == "pair") && !power.AllowsLink() {
			return nil, noPeer
		}
		switch q.Op {
		case "card":
			return result{"ok": true, "code": trust.Card(m.cfg.Identity.Cert) + "~" + ip}, nil
		case "status":
			r := m.status()
			r["interfaces"] = []string{ip}
			r["remoteFinger"] = "112233 445566 778899 AABBCC"
			return r, nil
		case "connect":
			if !m.cfg.match(q) || m.node != nil {
				return nil, noPeer
			}
			n, e := link.New(m.cfg.Identity, m.cfg.Peer, true)
			if e != nil {
				return nil, e
			}
			m.node = n
			m.listen = true
			m.initTransfer(n)
			pair, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			defer pair.Close()
			c, e := net.Dial("tcp4", pair.Addr().String())
			if e != nil {
				return nil, e
			}
			d, e := pair.Accept()
			if e != nil {
				c.Close()
				return nil, e
			}
			go other.Attach(t.Context(), c, "direct")
			go n.Attach(t.Context(), d, "direct")
			until := time.Now().Add(4 * time.Second)
			for !n.Present("direct") || !other.Present("direct") {
				if time.Now().After(until) {
					return nil, noPeer
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !offered {
				offered = true
				go panelOffers(t.Context(), other)
			}
			return result{"ok": true}, nil
		case "resolve", "webStart", "resolver":
			s, e := site.Parse(q.Origin)
			if e != nil || s.Origin() != "https://docs.test" || !m.cfg.match(q) || m.node == nil || !m.node.Present("direct") {
				return nil, noPeer
			}
			route := networkPath{"192.168.11.50", "en0", "192.168.11.1", "192.168.11.1", ""}
			if q.Op == "resolver" {
				m.approval.ask("dns", s.Origin(), route)
				return result{"ok": true, "dns": "192.168.11.1"}, nil
			}
			if q.Op == "resolve" {
				if !m.approval.take("dns", s.Origin(), route) || q.Resolver != route.target {
					return nil, noPeer
				}
				route.target = "10.20.30.4"
				m.approval.ask("share", s.Origin(), route)
				return result{"ok": true, "origin": s.Origin(), "target": route.target}, nil
			}
			route.target = q.Target
			if !m.approval.take("share", q.Origin, route) || !q.Enable || q.Target != "10.20.30.4" {
				return nil, noPeer
			}
			id, e := m.publish("web", s.Origin(), func(context.Context) (net.Conn, error) { return nil, noPeer }, newLease(time.Minute))
			return result{"ok": true, "id": id}, e
		case "webOpen":
			return m.openPage(q.ID, func(net.Conn) bool { return true })
		case "orcaStart":
			return result{"ok": true, "started": false, "reason": "app"}, nil
		}
		return m.process(q)
	}
	server := &http.Server{Handler: &panel, ReadTimeout: 5 * time.Second}
	defer server.Close()
	go server.Serve(l)
	fmt.Println("PANEL_FIXTURE", panel.url(), trust.Card(b.Cert))
	select {
	case <-done:
	case <-time.After(155 * time.Second):
		t.Fatal("panel did not exit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e = server.Shutdown(ctx); e != nil {
		t.Fatal(e)
	}
	if m.cfg.paired() || m.node != nil || len(m.grants) > 0 || len(m.entries) > 0 {
		t.Fatal("expected explicit unpair and cleanup")
	}
}

// Offer twice on a fixture connection so the browser can first decline,
// then approve a new request with a different one-use ID. No test API.
func panelOffers(ctx context.Context, other *link.Node) {

	const a, b = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	groups := []result{{"id": a, "name": "Windows 订阅 1", "url": "https://demo.example.test/transfer-private"}, {"id": b, "name": "Windows 订阅 2", "url": "https://demo.example.test/transfer-private-2"}}
	var nodes []result
	for i := 1; i <= 171; i++ {
		nodes = append(nodes, result{"id": fmt.Sprintf("%032x", i), "group": []string{a, b}[i%2], "name": fmt.Sprintf("Windows 节点 %03d", i), "favorite": i == 1, "spec": result{"protocol": "socks", "host": "transfer.example.test", "port": 1080 + i, "user": "fixture", "secret": "test-transfer-credential"}})
	}
	packet, err := json.Marshal(result{"version": 1, "groups": groups, "nodes": nodes})
	if err != nil {
		return
	}
	for attempt := 0; attempt < 2; attempt++ {
		send := new(librarysync.Session)
		finished := make(chan struct{})
		ok := send.Send(ctx, librarysync.Info{Nodes: len(nodes), Groups: 2, Feeds: 2, Size: len(packet)}, other.OpenLibrary, func(ctx context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			go func() { defer b.Close(); b.Write(packet) }()
			return a, nil
		}, func() { close(finished) })
		if !ok {
			return
		}
		select {
		case <-ctx.Done():
			send.Close()
			return
		case <-finished:
		}
		if send.Status().Phase != "declined" {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(650 * time.Millisecond):
		}
	}
}
