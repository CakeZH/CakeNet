package macproxy

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"time"
)

func inspect(ctx context.Context, path string, args ...string) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	b, e := cmd.Output()
	if e != nil || len(b) > 1<<20 {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func routeInterface(ctx context.Context, address string) string {
	family := "-inet"
	if strings.Contains(address, ":") {
		family = "-inet6"
	}
	report := inspect(ctx, "/sbin/route", "-n", "get", family, address)
	if strings.Contains(report, "REJECT") || strings.Contains(report, "BLACKHOLE") {
		return ""
	}
	for line := range strings.SplitSeq(report, "\n") {
		if k, v, _ := strings.Cut(line, ":"); strings.TrimSpace(k) == "interface" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

type uplink struct {
	iface string
	index int
}

func baseNetwork(ctx context.Context, staged string) (uplink, string) {
	if systemProxy(inspect(ctx, "/usr/sbin/scutil", "--proxy")) {
		return uplink{}, "请先关闭 Mac 上其他系统代理或自动代理配置。原设置保持不变。"
	}
	iface := routeInterface(ctx, "default")
	if !physical.MatchString(iface) {
		return uplink{}, "请先确认 Wi-Fi 或网线可用，断开其他全局 VPN 后再开启代理。"
	}
	if !preflightRoutes(iface, staged, func(ip string) string { return routeInterface(ctx, ip) }) {
		return uplink{}, "检测到其他隧道或地址冲突，请先退出相应 VPN。"
	}
	if inspect(ctx, "/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding") != "0" || inspect(ctx, "/usr/sbin/sysctl", "-n", "net.inet6.ip6.forwarding") != "0" {
		return uplink{}, "网络转发已开启或无法确认，请先检查互联网共享。"
	}
	nic, e := net.InterfaceByName(iface)
	if e != nil || nic.Flags&net.FlagUp == 0 {
		return uplink{}, "本机网络不可用。"
	}
	return uplink{iface, nic.Index}, ""
}
func (b uplink) active(ctx context.Context, tun string) bool {
	nic, e := net.InterfaceByName(b.iface)
	if e != nil || nic.Index != b.index || nic.Flags&net.FlagUp == 0 || routeInterface(ctx, "default") != b.iface {
		return false
	}
	for _, ip := range []string{"1.1.1.1", "223.5.5.5", dnsServer, "2606:4700:4700::1111"} {
		if routeInterface(ctx, ip) != tun {
			return false
		}
	}
	return firstResolverOK(inspect(ctx, "/usr/sbin/scutil", "--dns")) && !systemProxy(inspect(ctx, "/usr/sbin/scutil", "--proxy"))
}
func (e Engine) run(ctx context.Context, path []Spec, p Policy, notify report) string {
	if len(path) == 0 {
		return "请先选用可用节点。"
	}
	base, reason := baseNetwork(ctx, "")
	if reason != "" {
		return reason
	}
	first := path[len(path)-1]
	if reason = unsupported(first); reason != "" {
		return reason + "，请更换节点。"
	}
	notify("starting", "正在检查首跳和节点配置…")
	ip, err := bootstrap(ctx, first.Host)
	if err != nil {
		return "无法通过加密 DNS 获得首跳的公网 IPv4，请更换节点或检查当前网络。"
	}
	config, err := proxyConfig(path, ip, base.iface, p)
	if err != nil || e.check(ctx, config) != nil {
		return "当前节点或分流规则未通过内核检查，未更改网络。"
	}
	defer clear(config)
	if ctx.Err() != nil {
		return ""
	}
	notify("starting", "请在 macOS 系统提示中确认本次临时网络授权。")
	a, err := authorize(ctx)
	if err != nil {
		return "未完成管理员授权或无法创建临时网卡，代理未开启。"
	}
	defer permittedDevice.Store(nil)
	defer a.close()
	if now, msg := baseNetwork(ctx, a.iface); now != base || msg != "" {
		return "授权时网络发生变化，请检查后重试。"
	}
	core, err := e.start(ctx, config, a.device)
	if err != nil {
		return "无法启动内置 Xray，请检查应用完整性和系统权限。"
	}
	defer core.close()
	notify("starting", "正在核对 IPv4、IPv6 路由和加密 DNS…")
	if ctx.Err() != nil {
		return ""
	}
	if p.Selective && p.LocalLink {
		permittedDevice.Store(&devicePath{base.iface, a.iface, base.index})
	}
	if !a.activate() {
		return "系统无法安全建立临时路由或 DNS，已取消开启。"
	}
	deadline := time.Now().Add(9 * time.Second)
	for !base.active(ctx, a.iface) {
		if ctx.Err() != nil {
			return ""
		}
		if time.Now().After(deadline) || !core.live() {
			return "未通过路由或 DNS 检查，已撤销本次临时网络设置。"
		}
		time.Sleep(350 * time.Millisecond)
	}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	watch := monitor{
		alive: core.live, safe: func() bool { return base.active(ctx, a.iface) }, check: probeResolver,
		pause: core.close, gone: a.done, ticks: tick.C, interval: 45 * time.Second,
	}
	return watch.watch(ctx, notify)
}
