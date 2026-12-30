package macproxy

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	dnsServer  = "198.18.254.2"
	dnsURL     = "https://1.1.1.1/dns-query"
	testDomain = "example.com"
	fakePool   = "198.19.0.0/16"
)

var physical = regexp.MustCompile(`^en[0-9]{1,3}$`)
var reserved = []string{"0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "198.18.0.0/16", fakePool, "224.0.0.0/3"}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	for _, v := range reserved {
		if netip.MustParsePrefix(v).Contains(ip) {
			return false
		}
	}
	return !ip.Is6() || netip.MustParsePrefix("2000::/3").Contains(ip)
}
func unsupported(s Spec) string {
	if s.Port == 53 || s.Port == 853 || s.Host == "1.1.1.1" {
		return "首跳与 DNS 保护冲突"
	}
	if ip, e := netip.ParseAddr(s.Host); e == nil {
		if !ip.Is4() {
			return "首跳仅有 IPv6"
		}
		if !public(ip) {
			return "首跳不是公网地址"
		}
	}
	return ""
}
func (s Spec) pinned(ip netip.Addr) (Spec, error) {
	if !public(ip) || !ip.Is4() || ip.String() == "1.1.1.1" || unsupported(s) != "" {
		return Spec{}, errInput
	}
	if prior, e := netip.ParseAddr(s.Host); e == nil {
		if prior != ip {
			return Spec{}, errInput
		}
		return s, nil
	}
	if s.Security != "none" {
		s.SNI = first(s.SNI, s.Host)
	}
	if s.Network == "grpc" {
		s.Authority = first(s.Authority, s.Host)
	}
	if s.Network == "ws" || s.Network == "httpupgrade" || s.Network == "xhttp" {
		s.HeaderHost = first(s.HeaderHost, s.Host)
	}
	s.Host = ip.String()
	return s, nil
}

func (s Spec) outbound(tag string) obj {
	cfg := obj{"address": s.Host, "port": s.Port}
	switch s.Protocol {
	case "vmess":
		cfg["id"] = s.Secret
		cfg["security"] = s.Cipher
	case "vless":
		cfg["id"] = s.Secret
		cfg["encryption"] = s.Encryption
		if s.Flow != "" {
			cfg["flow"] = s.Flow
		}
	case "trojan":
		cfg["password"] = s.Secret
	case "shadowsocks":
		cfg["method"] = s.Cipher
		cfg["password"] = s.Secret
	case "socks", "http":
		if s.User != "" {
			cfg["user"] = s.User
			cfg["pass"] = s.Secret
		}
	}
	stream := obj{"network": s.Network, "security": s.Security}
	if s.Security != "none" {
		sec := obj{}
		if s.SNI != "" {
			sec["serverName"] = s.SNI
		}
		if s.FP != "" {
			sec["fingerprint"] = s.FP
		}
		if s.Security == "tls" && s.ALPN != "" {
			sec["alpn"] = strings.FieldsFunc(s.ALPN, func(r rune) bool { return r == ',' || r == ' ' })
		}
		if s.Security == "reality" {
			sec["password"] = s.PublicKey
			sec["shortId"] = s.ShortID
			sec["fingerprint"] = first(s.FP, "chrome")
			if s.Spider != "" {
				sec["spiderX"] = s.Spider
			}
		}
		stream[s.Security+"Settings"] = sec
	}
	switch s.Network {
	case "ws", "httpupgrade", "xhttp":
		t := obj{"path": first(s.Path, "/")}
		if s.HeaderHost != "" {
			t["host"] = s.HeaderHost
		}
		if s.Network == "xhttp" && s.Mode != "" {
			t["mode"] = s.Mode
		}
		stream[s.Network+"Settings"] = t
	case "grpc":
		g := obj{"serviceName": strings.TrimLeft(s.Path, "/"), "multiMode": s.Mode == "multi"}
		if s.Authority != "" {
			g["authority"] = s.Authority
		}
		stream["grpcSettings"] = g
	case "raw":
		if s.Header == "http" {
			r := obj{}
			if s.HeaderHost != "" {
				r["headers"] = obj{"Host": strings.Split(s.HeaderHost, ",")}
			}
			if s.Path != "" {
				r["path"] = strings.Split(s.Path, ",")
			}
			stream["rawSettings"] = obj{"header": obj{"type": "http", "request": r}}
		}
	}
	return obj{"tag": tag, "protocol": s.Protocol, "settings": cfg, "streamSettings": stream}
}
func noLog() obj { return obj{"loglevel": "none", "access": "none", "error": "none"} }
func deny() obj  { return obj{"tag": "deny", "protocol": "blackhole"} }
func chain(hops []Spec, tag, iface string) []obj {
	out := make([]obj, 0, len(hops))
	for i, s := range hops {
		name := tag
		if i > 0 {
			name += strconv.Itoa(i)
		}
		ob := s.outbound(name)
		stream := ob["streamSettings"].(obj)
		if i+1 < len(hops) {
			stream["sockopt"] = obj{"dialerProxy": tag + strconv.Itoa(i+1)}
		} else if iface != "" {
			stream["sockopt"] = obj{"interface": iface}
		}
		out = append(out, ob)
	}
	return out
}
func rule(tag string) obj { return obj{"inboundTag": []string{"device"}, "outboundTag": tag} }
func proxyConfig(hops []Spec, ip netip.Addr, iface string, p Policy) ([]byte, error) {
	if len(hops) == 0 || !p.valid() || !physical.MatchString(iface) {
		return nil, errInput
	}
	hops = slices.Clone(hops)
	pinned, e := hops[len(hops)-1].pinned(ip)
	if e != nil {
		return nil, e
	}
	hops[len(hops)-1] = pinned
	outputs := append([]obj{deny()}, chain(hops, "proxy", iface)...)
	outputs = append(outputs, obj{"tag": "dns-out", "protocol": "dns", "settings": obj{"nonIPQuery": "drop"}})
	if p.Selective {
		firewall := append(slices.Clone(reserved), "::/0")
		outputs = append(outputs, obj{"tag": "local", "protocol": "freedom", "settings": obj{"targetStrategy": "ForceIPv4", "firewall": []obj{{"action": "block", "ip": firewall}}}, "streamSettings": obj{"sockopt": obj{"interface": iface}}})
	}
	rules := []obj{
		{"inboundTag": []string{"resolver"}, "outboundTag": "proxy"},
		{"inboundTag": []string{"device"}, "ip": []string{"::/0"}, "outboundTag": "deny"},
		{"inboundTag": []string{"device"}, "network": "tcp,udp", "port": "53", "outboundTag": "dns-out"},
		{"inboundTag": []string{"device"}, "network": "tcp,udp", "port": "853", "outboundTag": "deny"},
		{"inboundTag": []string{"device"}, "ip": reserved, "outboundTag": "deny"},
	}
	choices := p.choices()
	var fake []string
	for i := 0; i < len(choices); {
		c := choices[i]
		i++
		values := slices.Clone(c.Values)
		for i < len(choices) && choices[i].Kind == c.Kind && choices[i].Exit == c.Exit {
			values = append(values, choices[i].Values...)
			i++
		}
		if c.Kind == "domain" {
			for j, v := range values {
				values[j] = domainPattern(v)
				if c.Exit == "proxy" && !domainMatches(testDomain, v) {
					fake = append(fake, values[j])
				}
			}
		}
		r := rule(c.Exit)
		key := c.Kind
		if key == "app" {
			key = "process"
		}
		r[key] = values
		// A direct decision always requires a positively identified Mac process.
		if c.Exit == "local" && key != "process" {
			r["process"] = []string{"/"}
		}
		rules = append(rules, r)
	}
	if p.Selective {
		r := rule("local")
		r["process"] = []string{"/"}
		rules = append(rules, r)
	}
	tail := rule("proxy")
	tail["network"] = "tcp,udp"
	rules = append(rules, tail)
	// "device" receives an already-created utun fd. Only the small session
	// helper touches routes/DNS. The network core runs as the logged-in user.
	sniff := obj{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
	in := obj{"protocol": "tun", "tag": "device", "settings": obj{"name": "utun10", "mtu": 1400}, "sniffing": sniff}
	servers := []any{dnsURL, obj{"address": dnsURL, "domains": []string{"full:" + testDomain}, "disableCache": true, "skipFallback": true, "finalQuery": true}}
	root := obj{"log": noLog(), "outbounds": outputs, "inbounds": []obj{in}, "routing": obj{"domainStrategy": "AsIs", "rules": rules}}
	if len(fake) > 0 {
		root["fakedns"] = obj{"ipPool": fakePool, "poolSize": 32768}
		servers = append(servers, obj{"address": "fakedns", "domains": fake, "queryStrategy": "UseIPv4", "skipFallback": true})
		sniff["destOverride"] = []string{"fakedns", "http", "tls", "quic"}
	}
	root["dns"] = obj{"tag": "resolver", "servers": servers, "queryStrategy": "UseIPv4", "disableCache": false, "serveStale": false, "disableFallback": false}
	return json.Marshal(root)
}
