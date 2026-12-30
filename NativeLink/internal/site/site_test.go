package site

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/trust"
)

func TestPrivateBindingsOnly(t *testing.T) {
	for _, bad := range []string{
		"", "ftp://intra.company", "https://user:secret@intra.company", "https://intra.company:22", "https://intra.company:48531", "http://intra.company:53",
		"https://*.example.org", "https://intra.company/test", "https://intra.company?x", "http://10.2.3.4/#x", "https://127.0.0.1", "http://localhost", "http://other.localhost",
		"http://1.2.3.4", "http://100.65.1.1", "http://169.254.169.254", "http://0x7f000001", "http://[::1]", "http://127.1", "http://10.0.0.0", "http://10.0.0.255",
		"https://ts.net", "https://app.ts.net", "https://intra.company.", "https://intra.company:0443", "https://example.org:", "http://name.example%00", "http://a.test\r\nHost:x", "http://intra.company/#",
	} {
		if _, e := Parse(bad); e == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	literal, err := Parse("https://192.168.4.2:8443")
	if err != nil || literal.Permits("192.168.4.3") || !literal.Permits("192.168.4.2") {
		t.Fatal("IP pin")
	}
	s, err := Parse("https://Network.company:443/")
	if err != nil || s.Origin() != "https://network.company" {
		t.Fatal(s, err)
	}
	for _, answers := range [][]string{{"1.1.1.1"}, {"10.0.1.5", "1.1.1.1"}, {"192.168.1.20", "10.0.1.5"}, {"::1"}, {}, {"172.16.1.100"}} {
		ip, e := s.Resolve(t.Context(), func(_ context.Context, h string) ([]netip.Addr, error) {
			if h != s.Host {
				t.Fatal(h)
			}
			var addrs []netip.Addr
			for _, a := range answers {
				addrs = append(addrs, netip.MustParseAddr(a))
			}
			return addrs, nil
		})
		if (e == nil) != (len(answers) == 1 && answers[0] == "172.16.1.100") || e == nil && !s.Permits(ip) {
			t.Fatal(answers)
		}
	}
}
func cert(t *testing.T, domain string) (tls.Certificate, *x509.CertPool) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{domain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}
func fixture(t *testing.T, origin string) (Site, link.Handler, *x509.CertPool, *atomic.Int32) {
	t.Helper()
	s, e := Parse(origin)
	if e != nil {
		t.Fatal(e)
	}
	visits := &atomic.Int32{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.Authority() || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Forwarded-For") != "" {
			t.Errorf("lost site identity")
			return
		}
		visits.Add(1)
		if r.Method == "POST" && r.URL.Path == "/login" && r.FormValue("fixture") == "ok" {
			http.SetCookie(w, &http.Cookie{Name: "sample", Value: "ok", Path: "/", Secure: s.Scheme == "https", HttpOnly: true})
			http.Redirect(w, r, "/signed-in", 303)
			return
		}
		if r.URL.Path == "/signed-in" {
			if c, e := r.Cookie("sample"); e == nil && c.Value == "ok" {
				io.WriteString(w, origin)
				return
			}
		}
		w.WriteHeader(401)
	})
	test := httptest.NewUnstartedServer(handler)
	var pool *x509.CertPool
	if s.Scheme == "https" {
		crt, trust := cert(t, s.Host)
		pool = trust
		test.TLS = &tls.Config{Certificates: []tls.Certificate{crt}}
		test.StartTLS()
	} else {
		test.Start()
	}
	t.Cleanup(test.Close)
	return s, s.Serve(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", test.Listener.Addr().String())
	}), pool, visits
}
func browser(t *testing.T, entry *Entry, roots *x509.CertPool) *http.Client {
	p, e := url.Parse("http://" + entry.Address)
	if e != nil {
		t.Fatal(e)
	}
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{Proxy: http.ProxyURL(p), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Jar: jar, Timeout: 5 * time.Second}
}
func login(t *testing.T, c *http.Client, origin string) {
	t.Helper()
	r, e := c.PostForm(origin+"/login", url.Values{"fixture": {"ok"}})
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	if e != nil || string(b) != origin || r.StatusCode != 200 || r.Request.URL.Host != strings.Split(origin, "//")[1] {
		t.Fatal(e, r.StatusCode, string(b))
	}
}
func TestBrowserLoginBothWays(t *testing.T) {
	a, _ := trust.New(trust.Device)
	b, _ := trust.New(trust.Device)
	x, e := link.New(a, b.Cert, false)
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	y, e := link.New(b, a.Cert, true)
	if e != nil {
		t.Fatal(e)
	}
	defer y.Close()
	aSite, serveA, rootA, hitsA := fixture(t, "https://first.example.test:8443")
	bSite, serveB, rootB, hitsB := fixture(t, "http://other.example.test:8080")
	id, e := x.Publish("web", aSite.Origin(), time.Minute, serveA)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = y.Publish("web", bSite.Origin(), time.Minute, serveB); e != nil {
		t.Fatal(e)
	}
	l, r := net.Pipe()
	go x.Attach(t.Context(), l, "direct")
	go y.Attach(t.Context(), r, "direct")
	until := time.Now().Add(4 * time.Second)
	for !x.Present("direct") || !y.Present("direct") {
		if time.Now().After(until) {
			t.Fatal("link")
		}
		time.Sleep(10 * time.Millisecond)
	}
	entry := func(n *link.Node, s Site) *Entry {
		q, ok := n.Find("web")
		if !ok || q.Origin != s.Origin() {
			t.Fatal("inventory")
		}
		b, e := s.Entry(t.Context(), func(ctx context.Context) (net.Conn, error) { return n.Open(ctx, q) }, func(net.Conn) bool { return true })
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(b.Close)
		return b
	}
	ea, eb := entry(y, aSite), entry(x, bSite)
	ca, cb := browser(t, ea, rootA), browser(t, eb, rootB)
	t.Run("concurrent forms", func(t *testing.T) {
		t.Run("private HTTPS", func(t *testing.T) { t.Parallel(); login(t, ca, aSite.Origin()) })
		t.Run("private HTTP", func(t *testing.T) { t.Parallel(); login(t, cb, bSite.Origin()) })
	})
	if hitsA.Load() != 2 || hitsB.Load() != 2 {
		t.Fatal("unexpected request count")
	}
	for _, raw := range []string{"http://other.example.test:80/", "http://192.168.2.1/", "http://example.test/", "http://127.0.0.1/", "http://other.example.test:8888/"} {
		response, e := cb.Get(raw)
		if e != nil || response.StatusCode != 403 {
			t.Fatal("different destination", raw, e)
		}
		response.Body.Close()
	}
	if _, err := ca.Get("https://blocked.example.test/"); err == nil {
		t.Fatal("CONNECT to another site")
	}
	if _, err := browser(t, ea, x509.NewCertPool()).Get(aSite.Origin()); err == nil {
		t.Fatal("trusted an unknown certificate")
	}
	spoof := browser(t, ea, rootA)
	spoof.Transport.(*http.Transport).TLSClientConfig.ServerName = "other.example.test"
	if _, err := spoof.Get(aSite.Origin()); err == nil {
		t.Fatal("wrong SNI")
	}
	if hitsA.Load() != 2 || hitsB.Load() != 2 {
		t.Fatal("extra outbound traffic")
	}
	x.Revoke(id)
	if _, err := ca.Get(aSite.Origin() + "/signed-in"); err == nil {
		t.Fatal("active HTTPS access after revoke")
	}
	login(t, cb, bSite.Origin())
}

func TestDisconnectedLocalWindowExpires(t *testing.T) {
	if (&Entry{expires: time.Now().UTC().Add(-time.Second), done: make(chan struct{})}).Alive() {
		t.Fatal("expired entry")
	}
	s, _ := Parse("https://demo.test")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e, err := s.Entry(ctx, func(context.Context) (net.Conn, error) { return nil, Err }, func(net.Conn) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if !e.Alive() {
		t.Fatal("fresh entry")
	}
	cancel()
	select {
	case <-e.done:
	case <-time.After(2 * time.Second):
		t.Fatal("entry failed to close")
	}
	if e.Alive() {
		t.Fatal("closed entry")
	}
}
