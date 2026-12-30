package macproxy

import (
	_ "embed"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

//go:embed SiteLists.txt
var siteLists string

type Pack struct {
	ID, Name      string
	Recommended   bool
	Apps, Domains []string
}

var packs = loadPacks()

func loadPacks() []Pack {
	groups := []Pack{
		{ID: "orca", Name: "Orca 与内置 AI", Recommended: true, Apps: []string{"/Applications/Orca.app/", "Orca", "Orca Helper", "Orca Helper (Renderer)", "Orca Helper (Plugin)", "Codex", "codex", "codex-code-mode-host", "codex-aarch64-apple-darwin", "codex-x86_64-apple-darwin"}},
		{ID: "editors", Name: "其他编辑器与 Git", Apps: []string{"/Applications/Visual Studio Code.app/", "/Applications/Cursor.app/", "Code", "Cursor", "Windsurf", "git", "git-remote-http", "git-remote-https", "git-lfs", "gh", "GitHub Desktop", "zed", "Antigravity", "Trae"}},
		{ID: "assist", Name: "其他 AI 助手", Apps: []string{"Claude", "claude", "claude-code", "opencode", "cursor-agent", "copilot", "copilot-language-server", "gemini"}},
		{ID: "tools", Name: "脚本与命令行", Apps: []string{"node", "python", "python3", "Python", "uv", "go", "cargo", "dotnet", "java", "ruby", "pwsh", "ssh", "curl", "wget", "bun", "deno"}},
		{ID: "google", Name: "Google 系列", Recommended: true},
		{ID: "youtube", Name: "YouTube", Recommended: true},
		{ID: "openai", Name: "ChatGPT 与 OpenAI", Recommended: true},
		{ID: "source", Name: "代码托管"},
		{ID: "ai", Name: "其他 AI 网站"},
		{ID: "packages", Name: "开发依赖"},
	}
	var current *Pack
	for line := range strings.SplitSeq(siteLists, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = nil
			for i := range groups {
				if groups[i].ID == line[1:len(line)-1] {
					current = &groups[i]
					break
				}
			}
			continue
		}
		if current == nil || !validDomain(strings.TrimPrefix(line, "full:")) {
			panic("invalid bundled site list")
		}
		current.Domains = append(current.Domains, line)
	}
	return groups
}

type Rule struct {
	Kind, Value, Exit string
	Disabled          bool
}
type Policy struct {
	Selective, LocalLink, Initialized bool
	Groups                            []string
	Split, Strict                     []Rule
}

func recommended() []string {
	var ids []string
	for _, p := range packs {
		if p.Recommended {
			ids = append(ids, p.ID)
		}
	}
	return ids
}
func (p *Policy) rules() *[]Rule {
	if p.Selective {
		return &p.Split
	}
	return &p.Strict
}
func appName(s string) string {
	s = strings.TrimSpace(s)
	if !clean(s, 512) || s == "" || strings.ContainsAny(s, "\\*?:\"<>|") {
		return ""
	}
	if !strings.Contains(s, "/") {
		return s
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" || !strings.HasPrefix(s, "/") || path.Clean(s) != s || strings.Contains(s, "/../") {
		return ""
	}
	if strings.HasSuffix(s, ".app") {
		return s + "/"
	}
	return s
}
func normalizeRule(r Rule) (Rule, error) {
	if r.Exit != "proxy" && r.Exit != "local" && r.Exit != "deny" {
		return Rule{}, errInput
	}
	v := strings.TrimSpace(r.Value)
	switch r.Kind {
	case "app":
		v = appName(v)
		if v == "" {
			return Rule{}, errInput
		}
	case "domain":
		v = strings.TrimSuffix(strings.ToLower(v), ".")
		if !validDomain(strings.TrimPrefix(v, "*.")) {
			return Rule{}, errInput
		}
	case "ip":
		if !strings.Contains(v, "/") {
			v += "/32"
		}
		n, e := netip.ParsePrefix(v)
		if e != nil || !n.Addr().Is4() {
			return Rule{}, errInput
		}
		v = n.Masked().String()
	default:
		return Rule{}, errInput
	}
	r.Value = v
	return r, nil
}
func (p Policy) valid() bool {
	seen := map[string]bool{}
	for _, id := range p.Groups {
		if seen[id] || !slices.ContainsFunc(packs, func(pk Pack) bool { return id == pk.ID }) {
			return false
		}
		seen[id] = true
	}
	for _, rules := range [][]Rule{p.Split, p.Strict} {
		if len(rules) > 500 {
			return false
		}
		keys := map[[2]string]bool{}
		for _, r := range rules {
			v, e := normalizeRule(r)
			key := [2]string{r.Kind, r.Value}
			if e != nil || v != r || keys[key] {
				return false
			}
			keys[key] = true
		}
	}
	for _, r := range p.Strict {
		if r.Exit == "local" {
			return false
		}
	}
	return true
}

type decision struct {
	Kind, Exit, Reason string
	Values             []string
}

// Keep preview and actual routing in exactly the same priority order.
func (p Policy) choices() []decision {
	var out []decision
	add := func(kind, exit, reason string, v []string) {
		if len(v) > 0 {
			out = append(out, decision{kind, exit, reason, v})
		}
	}
	rules := *p.rules()
	custom := func(r Rule) { add(r.Kind, r.Exit, "自定义规则 · "+r.Value, []string{r.Value}) }
	for _, r := range rules {
		if !r.Disabled && r.Exit == "deny" {
			custom(r)
		}
	}
	if !p.Selective {
		return out
	}
	add("app", "proxy", "CakeNet 本机检查", []string{"CakeNet"})
	for _, r := range rules {
		if !r.Disabled && r.Kind == "app" && r.Exit != "deny" {
			custom(r)
		}
	}
	for _, g := range packs {
		if slices.Contains(p.Groups, g.ID) {
			add("app", "proxy", g.Name, g.Apps)
		}
	}
	for _, kind := range []string{"domain", "ip"} {
		var list []Rule
		for _, r := range rules {
			if r.Kind == kind && !r.Disabled && r.Exit != "deny" {
				list = append(list, r)
			}
		}
		slices.SortStableFunc(list, func(a, b Rule) int {
			if kind == "ip" {
				return netip.MustParsePrefix(b.Value).Bits() - netip.MustParsePrefix(a.Value).Bits()
			}
			if strings.HasPrefix(a.Value, "*.") != strings.HasPrefix(b.Value, "*.") {
				if strings.HasPrefix(a.Value, "*.") {
					return 1
				}
				return -1
			}
			return len(b.Value) - len(a.Value)
		})
		for _, r := range list {
			custom(r)
		}
	}
	for _, g := range packs {
		if !slices.Contains(p.Groups, g.ID) {
			continue
		}
		var domains []string
		for _, d := range g.Domains {
			if strings.HasPrefix(d, "full:") {
				domains = append(domains, d[5:])
			} else {
				domains = append(domains, "domain:"+d)
			}
		}
		add("domain", "proxy", g.Name, domains)
	}
	return out
}
func domainMatches(s, pattern string) bool {
	if base, ok := strings.CutPrefix(pattern, "domain:"); ok {
		return s == base || strings.HasSuffix(s, "."+base)
	}
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		return strings.HasSuffix(s, "."+suffix)
	}
	return s == pattern
}
func domainPattern(v string) string {
	if strings.HasPrefix(v, "domain:") {
		return v
	}
	if x, ok := strings.CutPrefix(v, "*."); ok {
		return `regexp:^.+\.` + regexp.QuoteMeta(x) + "$"
	}
	return "full:" + v
}
func (p Policy) preview(dest, app string) (string, string, error) {
	dest = strings.TrimSpace(dest)
	app = strings.TrimSpace(app)
	if (dest == "" && app == "") || !clean(dest, 2048) {
		return "", "", errInput
	}
	if app != "" {
		app = appName(app)
		if app == "" {
			return "", "", errInput
		}
	}
	if dest != "" {
		if strings.Contains(dest, "://") {
			u, e := url.Parse(dest)
			if e != nil || u.User != nil || u.Scheme != "http" && u.Scheme != "https" {
				return "", "", errInput
			}
			dest = u.Hostname()
		}
		dest = normalizedHost(dest)
		if dest == "" {
			return "", "", errInput
		}
	}
	ip, e := netip.ParseAddr(dest)
	if e == nil {
		if ip.IsLoopback() {
			return "system", "本机回环连接", nil
		}
		if ip.Is6() {
			return "deny", "IPv6 保护", nil
		}
		for _, v := range reserved {
			if netip.MustParsePrefix(v).Contains(ip) {
				return "deny", "隧道保留地址", nil
			}
		}
	}
	for _, c := range p.choices() {
		for _, v := range c.Values {
			match := false
			switch c.Kind {
			case "app":
				match = app != "" && (app == v || !strings.Contains(v, "/") && path.Base(app) == v || strings.HasSuffix(v, "/") && strings.HasPrefix(app, v))
			case "ip":
				match = ip.IsValid() && netip.MustParsePrefix(v).Contains(ip)
			case "domain":
				match = dest != "" && domainMatches(dest, v)
			}
			if match {
				return c.Exit, c.Reason, nil
			}
		}
	}
	if !p.Selective {
		return "proxy", "全部代理", nil
	}
	return "local", "未命中，已识别的应用走本地", nil
}
