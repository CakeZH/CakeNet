package macproxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestSubscriptionGuards(t *testing.T) {
	const raw = "https://sub.example.test/list?token=fake"
	for _, bad := range []string{
		"http://a.test/list", "https://127.0.0.1/", "https://10.0.0.1/", "https://100.64.1.1", "https://foo.local/a", "https://u:p@x.test/x", "https://x.test:70000/", "https://x.test/#key", "https://x.test/list\r\nHeader: value", "file:///tmp", "https://[::1]/x",
	} {
		if validURL(bad) {
			t.Fatal("accepted unsafe URL")
		}
	}
	for _, next := range []string{"https://other.test/", "/other", "https://sub.example.test:8443/", "http://sub.example.test/", "https://u:p@sub.example.test/bad"} {
		calls := 0
		fetcher := transportFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Hostname() != "sub.example.test" || r.Header.Get("User-Agent") != "Fixture/1" || r.Header.Get("Referer") != "" || r.Header.Get("Cookie") != "" {
				t.Fatal("request headers")
			}
			h := http.Header{}
			status := 200
			if calls == 1 {
				status = 302
				h.Set("Location", next)
				h.Set("Set-Cookie", "session=value")
			}
			h.Set("Subscription-Userinfo", "upload=2; download=3; total=90; expire=1000")
			return &http.Response{StatusCode: status, Header: h, Request: r, Body: io.NopCloser(strings.NewReader("socks://user:pw@fixture.test:8080#node"))}, nil
		})
		p, u, e := fetch(t.Context(), Group{URL: raw, Agent: "Fixture/1"}, fetcher)
		if next == "/other" {
			if e != nil || calls != 2 || u.Used != 5 || u.Total != 90 || u.Expires != 1000 || len(p.Items) != 1 {
				t.Fatal("legitimate response failed", e)
			}
		} else if e == nil || calls != 1 {
			t.Fatal("escaped original provider")
		}
	}
}
func ask(t *testing.T, c *Controller, op string, q obj) obj {
	t.Helper()
	if q == nil {
		q = obj{}
	}
	q["op"] = op
	data, e := json.Marshal(q)
	if e != nil {
		t.Fatal(e)
	}
	return c.Handle(data, func() {})
}
func success(t *testing.T, c *Controller, op string, q obj) obj {
	t.Helper()
	out := ask(t, c, op, q)
	if out["ok"] != true {
		t.Fatalf("%s: %v", op, out["error"])
	}
	return out
}
func waitState(t *testing.T, c *Controller, state string) obj {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		v := success(t, c, "view", nil)
		if v["state"] == state && v["job"] == "" {
			return v
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timeout", state)
	return nil
}
func stubBackend() backend {
	return backend{
		validate: func(context.Context, []incoming) error { return nil }, save: func(Library) error { return nil },
		run: func(ctx context.Context, hops []Spec, p Policy, send report) string {
			send("on", "test")
			<-ctx.Done()
			return ""
		},
	}
}
func TestControllerGuards(t *testing.T) {
	b := stubBackend()
	var allowed atomic.Bool
	b.save = func(Library) error {
		if !allowed.Load() {
			return errVault
		}
		return nil
	}
	c := newController(b, empty())
	defer c.Close()
	for _, bad := range []string{`{"op":"start","config":{}}`, `{"op":"view"}{}`, `{"op":"testIP","id":"file:///"}`, `{"op":"start"}`, `{"op":"addresses"}`, `{"op":"database","file":"/etc/passwd"}`} {
		if c.Handle([]byte(bad), func() { t.Fatal("side effect") })["ok"] == true {
			t.Fatal("accepted invalid action")
		}
	}
	if ask(t, c, "icon", obj{"id": "Clay"})["ok"] == true || c.lib.Icon != "Ink" {
		t.Fatal("committed unsaved change")
	}
	allowed.Store(true)
	success(t, c, "import", obj{"text": "socks://private-username:private-password@confidential.example:443#Sample"})
	waitState(t, c, "off")
	id := c.lib.Nodes[0].ID
	success(t, c, "choose", obj{"id": id})
	waitState(t, c, "off")
	success(t, c, "group", obj{"name": "Provider", "url": "https://provider.test/?token=private-token", "agent": "private-agent"})
	v := success(t, c, "view", nil)
	raw, _ := json.Marshal(v)
	for _, secret := range []string{"private-username", "private-password", "confidential.example", "private-token", "private-agent", "provider.test"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("control page exposed sensitive data")
		}
	}
	if ask(t, c, "remove", obj{"ids": []string{id}, "confirm": true})["ok"] == true {
		t.Fatal("deleted selected node")
	}
	if ask(t, c, "scope", obj{"selective": true, "revision": 1})["ok"] == true {
		t.Fatal("committed stale settings")
	}
	for _, pair := range [][2]bool{{false, false}, {false, true}, {true, false}, {true, true}} {
		success(t, c, "scope", obj{"selective": pair[0], "localLink": pair[1]})
		dropped := false
		if c.Handle([]byte(`{"op":"start","confirm":true}`), func() { dropped = true })["ok"] != true {
			t.Fatal("startup")
		}
		waitState(t, c, "on")
		keep := pair[0] && pair[1]
		if c.AllowsLink() != keep || dropped == keep {
			t.Fatal("link decision")
		}
		for _, action := range []string{"start", "group", "refresh", "choose", "probe", "import", "scope"} {
			if ask(t, c, action, obj{"confirm": true})["ok"] == true {
				t.Fatal("changed state when active", action)
			}
		}
		success(t, c, "stop", nil)
		waitState(t, c, "off")
		if !c.AllowsLink() {
			t.Fatal("link stayed disabled")
		}
	}
}
func TestControllerReviewAndCancel(t *testing.T) {
	b := stubBackend()
	s := sample(t)
	b.download = func(context.Context, Group, []Spec) (parsed, Usage, error) {
		return parsed{Items: []incoming{{Name: "New", Spec: s}}}, Usage{}, nil
	}
	b.probe = func(ctx context.Context, list []target, report func(string, int)) { <-ctx.Done() }
	c := newController(b, empty())
	defer c.Close()
	v := success(t, c, "group", obj{"name": "Test", "url": "https://provider.test/list"})
	group := v["id"].(string)
	old, _ := parseLinks("socks://one.test:443#one\nsocks://two.test:443#two\nsocks://three.test:443#three")
	c.mu.Lock()
	c.lib.add(old, group)
	c.mu.Unlock()
	for _, confirm := range []bool{false, true} {
		success(t, c, "refresh", obj{"id": group, "confirm": true})
		status := waitState(t, c, "off")
		if status["pending"] == nil || len(c.lib.Nodes) != 3 {
			t.Fatal("replaced without confirmation")
		}
		success(t, c, "review", obj{"confirm": confirm})
	}
	if len(c.lib.Nodes) != 1 {
		t.Fatal("didn't commit after approval")
	}
	success(t, c, "probe", obj{"confirm": true})
	success(t, c, "cancel", nil)
	waitState(t, c, "off")
	if len(c.latency) != 0 {
		t.Fatal("committed cancelled measurements")
	}
}
func TestRuleProfiles(t *testing.T) {
	c := newController(stubBackend(), empty())
	defer c.Close()
	success(t, c, "rule", obj{"index": -1, "rule": obj{"kind": "domain", "value": "*.example.test", "exit": "deny"}})
	first := c.lib.SceneID
	success(t, c, "scope", obj{"selective": true})
	if len(c.lib.Policy.Split) != 1 {
		t.Fatal("missed existing blocks on first use")
	}
	success(t, c, "newScene", obj{"name": "Work", "id": first})
	if len(c.lib.Policy.Split) != 1 {
		t.Fatal("scene not copied")
	}
	success(t, c, "dropRule", obj{"index": 0})
	success(t, c, "switchScene", obj{"id": first})
	if len(c.lib.Policy.Split) != 1 {
		t.Fatal("scene aliased")
	}
}
