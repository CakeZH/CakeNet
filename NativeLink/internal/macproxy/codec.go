// Package macproxy holds the Mac client's local profile, policy, and engine.
// No subscription can supply executable configuration, log paths or listeners.
package macproxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxImport = 5_000_000
const maxRows = 5000

var errInput = errors.New("invalid or unsupported input")

type obj = map[string]any

// Comparable, normalized fields make duplicates independent of link encoding.
type Spec struct {
	Protocol                                                                                                                                        string
	Host                                                                                                                                            string
	Port                                                                                                                                            int
	Secret, User, Network, Security, SNI, HeaderHost, Path, Flow, Cipher, ALPN, FP, PublicKey, ShortID, Mode, Header, Spider, Encryption, Authority string
}
type incoming struct {
	Name   string
	Spec   Spec
	Source string
}
type parsed struct {
	Items                []incoming
	Rejected, Duplicates int
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
func clean(s string, n int) bool {
	return len(s) <= n && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) == -1
}
func safeTitle(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" || !clean(s, 440) || utf8.RuneCountInString(s) > 110 || strings.Contains(s, "://") {
		return fallback
	}
	return s
}
func validDomain(s string) bool {
	if len(s) > 253 || s == "" || !strings.Contains(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, part := range labels {
		if len(part) < 1 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz")
}
func normalizedHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if ip, e := netip.ParseAddr(s); e == nil && ip.Zone() == "" {
		return ip.Unmap().String()
	}
	if validDomain(s) {
		return s
	}
	return ""
}
func (s Spec) checked() (Spec, error) {
	fail := func() (Spec, error) { return Spec{}, errInput }
	for _, v := range []string{s.User, s.Host, s.SNI, s.HeaderHost, s.Flow, s.Cipher, s.ALPN, s.FP, s.PublicKey, s.ShortID, s.Mode, s.Header, s.Network, s.Security, s.Protocol, s.Authority} {
		if !clean(v, 1024) {
			return fail()
		}
	}
	if !clean(s.Secret, 4096) || !clean(s.Path, 8192) || !clean(s.Spider, 2048) || !clean(s.Encryption, 2048) {
		return fail()
	}
	s.Host = normalizedHost(s.Host)
	if s.Host == "" || s.Port < 1 || s.Port > 65535 {
		return fail()
	}
	s.Protocol = strings.ToLower(s.Protocol)
	switch s.Protocol {
	case "ss":
		s.Protocol = "shadowsocks"
	case "socks5":
		s.Protocol = "socks"
	case "vmess", "vless", "shadowsocks", "trojan", "socks", "http":
	default:
		return fail()
	}
	s.Network = strings.ToLower(s.Network)
	switch s.Network {
	case "tcp", "":
		s.Network = "raw"
	case "splithttp":
		s.Network = "xhttp"
	case "raw", "ws", "grpc", "xhttp", "httpupgrade":
	default:
		return fail()
	}
	s.Security = strings.ToLower(first(s.Security, "none"))
	switch s.Security {
	case "none", "tls":
	case "reality":
		if s.PublicKey == "" {
			return fail()
		}
	default:
		return fail()
	}
	if s.Protocol == "socks" || s.Protocol == "http" {
		if s.Secret != "" && s.User == "" {
			return fail()
		}
	} else if strings.TrimSpace(s.Secret) == "" {
		return fail()
	}
	if s.Protocol == "shadowsocks" && s.Cipher == "" {
		return fail()
	}
	if s.Protocol == "vmess" {
		s.Cipher = first(s.Cipher, "auto")
	}
	if s.Protocol == "vless" {
		s.Encryption = first(s.Encryption, "none")
	}
	s.Header = first(s.Header, "none")
	if s.Network == "raw" && s.Header != "none" && s.Header != "http" {
		return fail()
	}
	return s, nil
}
func unbase(s string) (string, error) {
	s = strings.Join(strings.Fields(s), "")
	b, e := base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "=")))
	if e != nil || !utf8.Valid(b) {
		return "", errInput
	}
	return string(b), nil
}
func field(m obj, k string) string {
	switch v := m[k].(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
	return ""
}
func truth(s string) bool { return s == "1" || strings.EqualFold(s, "true") }
func makeItem(name string, s Spec) (incoming, error) {
	v, e := s.checked()
	if e != nil {
		return incoming{}, errInput
	}
	return incoming{safeTitle(name, strings.ToUpper(v.Protocol)+" 节点"), v, ""}, nil
}
func single(input string) (incoming, error) {
	fail := func() (incoming, error) { return incoming{}, errInput }
	scheme, part, ok := strings.Cut(strings.TrimSpace(input), "://")
	scheme = strings.ToLower(scheme)
	if !ok || !clean(input, 64000) || scheme == "http" || scheme == "https" {
		return fail()
	}
	body, frag, _ := strings.Cut(part, "#")
	if scheme == "vmess" && !strings.Contains(body, "@") {
		b, e := unbase(body)
		var values obj
		if e != nil || json.Unmarshal([]byte(b), &values) != nil {
			return fail()
		}
		v := func(k string) string { return field(values, k) }
		if first(v("aid"), "0") != "0" || truth(v("allowInsecure")) || truth(v("insecure")) || v("ech") != "" || v("plugin") != "" {
			return fail()
		}
		port, _ := strconv.Atoi(v("port"))
		return makeItem(v("ps"), Spec{Protocol: "vmess", Host: v("add"), Port: port, Secret: v("id"), Network: v("net"), Security: v("tls"), SNI: v("sni"), HeaderHost: v("host"), Path: v("path"), Cipher: v("scy"), ALPN: v("alpn"), FP: v("fp"), Header: v("type"), Mode: v("mode"), Authority: v("authority")})
	}
	if scheme == "ss" && !strings.Contains(body, "@") {
		raw, e := unbase(body)
		i := strings.LastIndexByte(raw, '@')
		if e != nil || i < 1 {
			return fail()
		}
		part = base64.RawURLEncoding.EncodeToString([]byte(raw[:i])) + raw[i:] + "#" + frag
	}
	u, e := url.Parse(scheme + "://" + part)
	if e != nil || u.Host == "" || u.Path != "" && u.Path != "/" {
		return fail()
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil {
		return fail()
	}
	q, e := url.ParseQuery(strings.ReplaceAll(u.RawQuery, "+", "%2B"))
	if e != nil {
		return fail()
	}
	for k, vals := range q {
		if len(vals) != 1 {
			return fail()
		}
		switch strings.ToLower(k) {
		case "insecure", "allowinsecure", "skiptlsverify", "skip-cert-verify":
			if !strings.EqualFold(vals[0], "false") && vals[0] != "0" && vals[0] != "" {
				return fail()
			}
		case "plugin", "ech", "pqv", "pcs", "cert", "certsha", "finalmask", "pinnedpeercertificatechainsha256":
			if vals[0] != "" {
				return fail()
			}
		case "extra":
			if vals[0] != "" && vals[0] != "{}" {
				return fail()
			}
		}
	}
	v := q.Get
	secret := u.User.Username()
	if pw, ok := u.User.Password(); ok {
		secret += ":" + pw
	}
	var user, cipher string
	if scheme == "ss" || scheme == "socks" || scheme == "socks5" {
		if secret != "" {
			if !strings.Contains(secret, ":") {
				secret, e = unbase(secret)
				if e != nil {
					return fail()
				}
			}
			prefix, pw, ok := strings.Cut(secret, ":")
			if !ok {
				return fail()
			}
			if scheme == "ss" {
				cipher = prefix
			} else {
				user = prefix
			}
			secret = pw
		}
	}
	security, path := v("security"), v("path")
	if scheme == "vmess" {
		cipher = v("encryption")
	}
	if scheme == "trojan" {
		security = first(security, "tls")
	}
	if v("type") == "grpc" {
		path = first(v("serviceName"), path)
	}
	enc := ""
	if scheme == "vless" {
		enc = v("encryption")
	}
	return makeItem(u.Fragment, Spec{Protocol: scheme, Host: u.Hostname(), Port: port, Secret: secret, User: user, Network: v("type"), Security: security, SNI: v("sni"), HeaderHost: v("host"), Path: path, Flow: v("flow"), Cipher: cipher, ALPN: v("alpn"), FP: v("fp"), PublicKey: v("pbk"), ShortID: v("sid"), Mode: v("mode"), Header: v("headerType"), Spider: v("spx"), Encryption: enc, Authority: v("authority")})
}
func parseLinks(input string) (parsed, error) {
	if len(input) > maxImport || !utf8.ValidString(input) {
		return parsed{}, errInput
	}
	input = strings.TrimPrefix(strings.TrimSpace(input), "\ufeff")
	if !strings.Contains(input, "://") {
		var e error
		input, e = unbase(input)
		if e != nil {
			return parsed{}, errInput
		}
	}
	p := parsed{}
	seen := map[Spec]bool{}
	for raw := range strings.SplitSeq(strings.TrimPrefix(input, "\ufeff"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(p.Items)+p.Rejected+p.Duplicates >= maxRows {
			return parsed{}, errInput
		}
		v, e := single(line)
		if e != nil {
			p.Rejected++
			continue
		}
		if seen[v.Spec] {
			p.Duplicates++
			continue
		}
		seen[v.Spec] = true
		p.Items = append(p.Items, v)
	}
	if len(p.Items) == 0 {
		return parsed{}, errInput
	}
	return p, nil
}

// Share only if the link survives a lossless round trip. Never hand a secret
// back to the control page. The Mac adapter writes directly to the pasteboard.
func (s Spec) link(name string) (string, error) {
	netType := s.Network
	if netType == "raw" {
		netType = "tcp"
	}
	scheme := s.Protocol
	var raw string
	switch scheme {
	case "http":
		return "", errInput
	case "vmess":
		b, _ := json.Marshal(obj{"v": "2", "ps": name, "add": s.Host, "port": strconv.Itoa(s.Port), "id": s.Secret, "aid": "0", "scy": s.Cipher, "net": netType, "type": s.Header, "host": s.HeaderHost, "path": s.Path, "tls": s.Security, "sni": s.SNI, "alpn": s.ALPN, "fp": s.FP, "mode": s.Mode, "authority": s.Authority})
		raw = "vmess://" + base64.StdEncoding.EncodeToString(b)
	default:
		u := url.URL{Scheme: scheme, Host: net.JoinHostPort(s.Host, strconv.Itoa(s.Port)), Fragment: name}
		switch scheme {
		case "shadowsocks":
			u.Scheme = "ss"
			u.User = url.User(base64.RawURLEncoding.EncodeToString([]byte(s.Cipher + ":" + s.Secret)))
		case "socks":
			if s.User != "" {
				u.User = url.UserPassword(s.User, s.Secret)
			}
		default:
			u.User = url.User(s.Secret)
		}
		q := url.Values{}
		for k, v := range map[string]string{"type": netType, "security": s.Security, "sni": s.SNI, "host": s.HeaderHost, "flow": s.Flow, "alpn": s.ALPN, "fp": s.FP, "pbk": s.PublicKey, "sid": s.ShortID, "spx": s.Spider, "mode": s.Mode, "headerType": s.Header, "encryption": s.Encryption, "authority": s.Authority} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if s.Path != "" {
			if s.Network == "grpc" {
				q.Set("serviceName", s.Path)
			} else {
				q.Set("path", s.Path)
			}
		}
		u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
		raw = u.String()
	}
	item, e := single(raw)
	if e != nil || item.Spec != s {
		return "", errInput
	}
	return raw, nil
}
