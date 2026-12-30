// Package site defines a single approved intranet origin. Configuration
// never includes a password, starting URL path, session token or wildcard.
package site

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"cakenet.local/link/internal/trust"
)

var Err = errors.New("invalid intranet site")
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var tld = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

type Site struct {
	Scheme string
	Host   string
	Port   int
}

func Parse(raw string) (Site, error) {
	if len(raw) > 300 || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\\@%?#\r\n\t ") {
		return Site{}, Err
	}
	u, e := url.Parse(raw)
	if e != nil || u.Opaque != "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.Host == "" || strings.HasSuffix(u.Host, ":") {
		return Site{}, Err
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || len(host) > 253 {
		return Site{}, Err
	}
	if !trust.PrivateIP(host) {
		if _, e := netip.ParseAddr(host); e == nil {
			return Site{}, Err
		}
		names := strings.Split(host, ".")
		last := names[len(names)-1]
		if len(names) < 2 || !tld.MatchString(last) || last == "localhost" || last == "onion" || last == "arpa" || last == "invalid" || host == "ts.net" || strings.HasSuffix(host, ".ts.net") {
			return Site{}, Err
		}
		for _, n := range names {
			if !label.MatchString(n) || strings.HasPrefix(n, "xn--") {
				return Site{}, Err
			}
		}
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if u.Port() != "" {
		port, e = strconv.Atoi(u.Port())
		if e != nil || strconv.Itoa(port) != u.Port() {
			return Site{}, Err
		}
	}
	if !(u.Scheme == "https" && (port == 443 || port == 8443 || port == 9443) || u.Scheme == "http" && (port == 80 || port == 8080 || port == 8000 || port == 8888)) {
		return Site{}, Err
	}
	s := Site{u.Scheme, host, port}
	if !s.Matches(u.Host) {
		return Site{}, Err
	}
	return s, nil
}
func (s Site) Authority() string {
	if (s.Scheme == "https" && s.Port == 443) || (s.Scheme == "http" && s.Port == 80) {
		return s.Host
	}
	return s.Address()
}
func (s Site) Address() string { return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) }
func (s Site) Origin() string  { return s.Scheme + "://" + s.Authority() }
func (s Site) Matches(authority string) bool {
	return strings.EqualFold(authority, s.Authority()) || strings.EqualFold(authority, s.Address())
}
func (s Site) Permits(ip string) bool {
	valid, e := Parse(s.Origin())
	return e == nil && valid == s && trust.PrivateIP(ip) && (!trust.PrivateIP(s.Host) || s.Host == ip)
}

// Resolution happens only on the sharing end, with an explicit action.
// A mixed set or more than one distinct answer requires a manual pin.
func (s Site) Resolve(ctx context.Context, resolve func(context.Context, string) ([]netip.Addr, error)) (string, error) {
	if trust.PrivateIP(s.Host) {
		return s.Host, nil
	}
	ctx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	addrs, e := resolve(ctx, s.Host)
	if e != nil {
		return "", Err
	}
	selected := ""
	for _, a := range addrs {
		p := a.Unmap().String()
		if !s.Permits(p) || selected != "" && selected != p {
			return "", Err
		}
		selected = p
	}
	if selected == "" {
		return "", Err
	}
	return selected, nil
}
