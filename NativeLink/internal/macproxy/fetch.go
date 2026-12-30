package macproxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func validURL(raw string) bool {
	if !clean(raw, 8192) || strings.ContainsAny(raw, "#\\ ") {
		return false
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Opaque != "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		v, e := strconv.Atoi(u.Port())
		if e != nil || v < 1 || v > 65535 {
			return false
		}
	}
	h := normalizedHost(u.Hostname())
	if ip, e := netip.ParseAddr(h); e == nil {
		return public(ip)
	}
	return h != "" && !strings.HasSuffix(h, ".localhost") && !strings.HasSuffix(h, ".local")
}
func readLimited(r io.Reader, limit int) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, int64(limit+1)))
	if e != nil || len(b) > limit {
		return nil, errInput
	}
	return b, nil
}
func resolvePublic(ctx context.Context, host string) (netip.Addr, error) {
	if ip, e := netip.ParseAddr(host); e == nil {
		if !public(ip) {
			return netip.Addr{}, errInput
		}
		return ip, nil
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if e != nil || len(ips) == 0 {
		return netip.Addr{}, errInput
	}
	chosen := ips[0].Unmap()
	for _, ip := range ips {
		if !public(ip) {
			return netip.Addr{}, errInput
		}
		if ip.Is4() && !chosen.Is4() {
			chosen = ip
		}
	}
	return chosen, nil
}
func directHTTP() *http.Transport {
	return &http.Transport{
		DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10, TLSHandshakeTimeout: 8 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, e := net.SplitHostPort(address)
			if e != nil {
				return nil, errInput
			}
			ip, e := resolvePublic(ctx, host)
			if e != nil {
				return nil, errInput
			}
			// Dial the exact IP we checked, never a second lookup.
			return (&net.Dialer{Timeout: 6 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		},
	}
}
func cancelRedirect(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
func usage(header string) Usage {
	var u Usage
	seen := map[string]bool{}
	for pair := range strings.SplitSeq(header, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(pair), "=")
		n, e := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		k = strings.ToLower(strings.TrimSpace(k))
		if e != nil || n < 0 || n >= 1<<61 || seen[k] {
			continue
		}
		seen[k] = true
		switch k {
		case "upload", "download":
			u.Used += n
		case "total":
			u.Total = n
		case "expire":
			if n < 253402300800 {
				u.Expires = n
			}
		}
	}
	return u
}
func effectivePort(u *url.URL) string { return first(u.Port(), "443") }
func fetch(ctx context.Context, g Group, via http.RoundTripper) (parsed, Usage, error) {
	fail := func() (parsed, Usage, error) { return parsed{}, Usage{}, errInput }
	if !validURL(g.URL) || !agentOK(g.Agent) {
		return fail()
	}
	base, _ := url.Parse(g.URL)
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	client := &http.Client{Transport: via, CheckRedirect: func(next *http.Request, prev []*http.Request) error {
		if len(prev) >= 4 || !validURL(next.URL.String()) || !strings.EqualFold(next.URL.Hostname(), base.Hostname()) || effectivePort(next.URL) != effectivePort(base) {
			return errInput
		}
		next.Header.Del("Referer")
		return nil
	}}
	defer client.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, g.URL, nil)
	if e != nil {
		return fail()
	}
	req.Header.Set("User-Agent", first(g.Agent, "v2rayN/7.22.7"))
	res, e := client.Do(req)
	if e != nil {
		return fail()
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > maxImport {
		return fail()
	}
	b, e := readLimited(res.Body, maxImport)
	if e != nil {
		return fail()
	}
	defer clear(b)
	p, e := parseLinks(string(b))
	if e != nil {
		return fail()
	}
	return p, usage(res.Header.Get("Subscription-Userinfo")), nil
}

// Resolve just the first hop before creating the tunnel, without a bootstrap
// system lookup. No redirect, plaintext fallback or user-supplied resolver.
func bootstrap(ctx context.Context, host string) (netip.Addr, error) {
	if ip, e := netip.ParseAddr(host); e == nil {
		if !public(ip) || !ip.Is4() {
			return netip.Addr{}, errInput
		}
		return ip, nil
	}
	if !validDomain(host) {
		return netip.Addr{}, errInput
	}
	client := directHTTP()
	client.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "cloudflare-dns.com:443" {
			return nil, errInput
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", "1.1.1.1:443")
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://cloudflare-dns.com/dns-query?name="+url.QueryEscape(host)+"&type=A", nil)
	if e != nil {
		return netip.Addr{}, errInput
	}
	req.Header.Set("Accept", "application/dns-json")
	res, e := client.RoundTrip(req)
	if e != nil {
		return netip.Addr{}, errInput
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return netip.Addr{}, errInput
	}
	data, e := readLimited(res.Body, 65536)
	if e != nil {
		return netip.Addr{}, errInput
	}
	var msg struct {
		Status int
		Answer []struct {
			Type int
			Data string
		}
	}
	if json.Unmarshal(data, &msg) != nil || msg.Status != 0 {
		return netip.Addr{}, errInput
	}
	for _, r := range msg.Answer {
		if ip, e := netip.ParseAddr(r.Data); e == nil && r.Type == 1 && ip.Is4() && public(ip) && ip.String() != "1.1.1.1" {
			return ip, nil
		}
	}
	return netip.Addr{}, errInput
}
