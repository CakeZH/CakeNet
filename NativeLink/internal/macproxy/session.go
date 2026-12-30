package macproxy

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// After opening the utun, the point-to-point gateway already belongs to
// it. Before enabling the split defaults all public probes must still use
// the original physical adapter. Never mistake our staged link for a VPN.
func preflightRoutes(physicalName, staged string, route func(string) string) bool {
	if !physical.MatchString(physicalName) {
		return false
	}
	for _, ip := range []string{"1.1.1.1", "223.5.5.5", dnsServer, "198.19.1.1"} {
		want := physicalName
		if staged != "" && ip == dnsServer {
			want = staged
		}
		if route(ip) != want {
			return false
		}
	}
	return true
}

type devicePath struct {
	physical, tunnel string
	index            int
}

var permittedDevice atomic.Pointer[devicePath]

// For a previously approved private service only. Refuse unknown tunnels,
// a changed physical interface or a scope from a prior session.
func DeviceScope(base, tunnel string, index int) bool {
	d := permittedDevice.Load()
	return d != nil && d.physical == base && d.tunnel == tunnel && d.index == index && physical.MatchString(base) && index > 0
}

type report func(phase, message string)
type runner func(context.Context, []Spec, Policy, report) string

func firstResolverOK(text string) bool {
	found, has := false, false
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "resolver #") {
			if found {
				break
			}
			found = true
			continue
		}
		if !found {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(k, "nameserver["):
			if strings.TrimSpace(v) != dnsServer {
				return false
			}
			has = true
		case strings.TrimSpace(k) == "domain" && strings.TrimSpace(v) != "":
			return false
		}
	}
	return found && has
}
func systemProxy(text string) bool {
	if !strings.Contains(text, "{") {
		return true
	}
	for line := range strings.SplitSeq(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(v) != "1" {
			continue
		}
		switch strings.TrimSpace(k) {
		case "HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable":
			return true
		}
	}
	return false
}
func probeResolver(ctx context.Context) bool {
	ctx, stop := context.WithTimeout(ctx, 7*time.Second)
	defer stop()
	r := net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		proto := "udp4"
		if strings.HasPrefix(network, "tcp") {
			proto = "tcp4"
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, proto, net.JoinHostPort(dnsServer, "53"))
	}}
	ips, e := r.LookupNetIP(ctx, "ip4", testDomain+".")
	if e != nil {
		return false
	}
	for _, ip := range ips {
		if ip.Is4() && public(ip) && ip != netip.MustParseAddr("1.1.1.1") {
			return true
		}
	}
	return false
}

// No fallback switch when the protected path stops working. While netagent
// is still alive retain the utun (and its routes) without a packet consumer.
type monitor struct {
	alive    func() bool
	safe     func() bool
	check    func(context.Context) bool
	pause    func()
	gone     <-chan struct{}
	ticks    <-chan time.Time
	interval time.Duration
}

func (m monitor) watch(ctx context.Context, notify report) string {
	next := time.Time{}
	ready := false
	failures := 0
	for {
		if ctx.Err() != nil {
			return ""
		}
		select {
		case <-m.gone:
			return "临时网络服务已退出，保护已失效。请检查当前网络。"
		default:
		}
		reason := ""
		if !m.alive() {
			reason = "代理内核已退出"
		} else if !m.safe() {
			reason = "路由、DNS 或网络接口发生变化"
		} else if !time.Now().Before(next) {
			if m.check(ctx) {
				failures = 0
				if !ready {
					notify("on", "代理已开启")
					ready = true
				}
				next = time.Now().Add(m.interval)
			} else {
				failures++
				if failures >= 2 {
					reason = "节点或加密 DNS 检查失败"
				}
			}
		}
		if ctx.Err() != nil {
			return ""
		}
		if reason != "" {
			m.pause()
			notify("paused", reason+"。已暂停隧道转发，请关闭代理后检查网络。")
			select {
			case <-ctx.Done():
				return ""
			case <-m.gone:
				return "临时网络服务意外退出，保护已失效。请检查当前网络。"
			}
		}
		select {
		case <-ctx.Done():
			return ""
		case <-m.gone:
			return "临时网络服务意外退出，保护已失效。请检查当前网络。"
		case <-m.ticks:
		}
	}
}
