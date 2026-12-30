package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/trust"
)

type fake func(*http.Request) (*http.Response, error)

func (f fake) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func mock(t *testing.T, a *api, fn func(string, string) (int, string)) {
	a.client.Transport = fake(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "api-v2.zrok.io" || r.Header.Get("X-TOKEN") != "dummy-key" || r.Header.Get("Content-Type") != mime {
			t.Fatal("wrong account boundary")
		}
		var raw []byte
		if r.Body != nil {
			raw, _ = io.ReadAll(r.Body)
		}
		code, reply := fn(r.URL.Path, string(raw))
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
}
func TestAccountScope(t *testing.T) {
	if Token("zrok2 enable dummy-key") != "dummy-key" || Token("zrok2 enable bad command") != "" || Token("ignored\nsecret") != "" || Token("short") != "" {
		t.Fatal("unexpected input")
	}
	if Pair("A", "B") == Pair("A", "C") {
		t.Fatal("pair labels")
	}
	a := newAPI("dummy-key")
	mock(t, a, func(op, s string) (int, string) {
		switch op {
		case "/api/v2/overview":
			return 200, `{"environments":[{"environment":{"description":"other"},"shares":[{"target":"CakeNet-pair","shareMode":"private","backendMode":"tcpTunnel","shareToken":"other"}]},{"environment":{"description":"mine"},"shares":[{"target":"CakeNet-pair","shareMode":"public","backendMode":"tcpTunnel","shareToken":"public","createdAt":9},{"target":"CakeNet-pair","shareMode":"private","backendMode":"tcpTunnel","shareToken":"ok","createdAt":1}]}]}`
		case "/api/v2/share":
			for _, p := range []string{`"shareMode":"private"`, `"permissionMode":"closed"`, `"backendMode":"tcpTunnel"`} {
				if !strings.Contains(s, p) {
					t.Fatal("unsafe share")
				}
			}
			return 201, `{"shareToken":"ok"}`
		case "/api/v2/access":
			return 401, "secret"
		}
		t.Fatal("unexpected operation")
		return 500, ""
	})
	if v, e := a.create(t.Context(), "id"); e != nil || v != "ok" {
		t.Fatal("create")
	}
	if v, e := a.discover(t.Context(), "mine"); e != nil || v != "ok" {
		t.Fatal("select")
	}
	if _, e := a.discover(t.Context(), "else"); e != waiting {
		t.Fatal("wrong pair")
	}
	if e := a.access(t.Context(), "id", "ok"); e != unauthorized {
		t.Fatal("auth rejection")
	}
	if _, e := config(`{"ztAPI":"https://example.org","id":{"key":"file:/secret","ca":"pem:ca","cert":"pem:leaf"}}`); e == nil {
		t.Fatal("file identity accepted")
	}
}
func TestEarlyFailureRevokesAndRetries(t *testing.T) {
	var saved string
	r := New("dummy-key", "mine", true, "", func(id string) error { saved = id; return nil })
	retries := 0
	mock(t, r.api, func(op, s string) (int, string) {
		switch op {
		case "/api/v2/enable":
			return 201, `{"identity":"sample","cfg":"{}"}`
		case "/api/v2/share":
			return 503, ""
		case "/api/v2/overview":
			return 200, `{"environments":[{"environment":{"zId":"sample"}}]}`
		case "/api/v2/disable":
			if !strings.Contains(s, `"identity":"sample"`) {
				t.Fatal("wrong receipt")
			}
			retries++
			if retries <= 2 {
				return 503, ""
			}
			return 204, ""
		}
		t.Fatal("unexpected operation")
		return 500, ""
	})
	n, _, _ := newPair(t)
	if r.session(t.Context(), n) == nil || saved != "sample" || r.Pending() != saved {
		t.Fatal("lost pending cleanup")
	}
	if r.clean() != nil || saved != "" || r.Pending() != "" || retries != 3 {
		t.Fatal("not cleaned")
	}
}
func newPair(t *testing.T) (*link.Node, *link.Node, string) {
	w, err := trust.New(trust.Device)
	if err != nil {
		t.Fatal("identity")
	}
	m, err := trust.New(trust.Device)
	if err != nil {
		t.Fatal("identity")
	}
	x, err := link.New(w, m.Cert, false)
	if err != nil {
		t.Fatal("pair")
	}
	t.Cleanup(x.Close)
	y, err := link.New(m, w.Cert, true)
	if err != nil {
		t.Fatal("pair")
	}
	t.Cleanup(y.Close)
	return x, y, Pair(trust.Fingerprint(w.Cert), trust.Fingerprint(m.Cert))
}
func loopback(_ context.Context, c net.Conn) { io.Copy(c, c) }
func checkEcho(t *testing.T, n *link.Node) {
	t.Helper()
	item, ok := n.Find("web")
	if !ok {
		t.Fatal("missing authorized service")
	}
	c, err := n.Open(t.Context(), item)
	if err != nil {
		t.Fatal("open")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	fake := bytes.Repeat([]byte("synthetic"), 32)
	if _, err = c.Write(fake); err != nil {
		t.Fatal("write")
	}
	rep := make([]byte, len(fake))
	if _, err = io.ReadFull(c, rep); err != nil || !bytes.Equal(rep, fake) {
		t.Fatal("echo")
	}
}
