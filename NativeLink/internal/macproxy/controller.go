package macproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// All operations are on local IDs. No published endpoint accepts file paths,
// arbitrary commands or a ready-made core configuration.
type action struct {
	Op, ID, Name, Group, Text, URL, Agent, Previous, Next, App                    string
	IDs                                                                           []string
	Spec                                                                          Spec
	Rule                                                                          Rule
	Selective, LocalLink, Favorite, Remove, RemoveURL, Disabled, ViaNode, Confirm bool
	Index, Hours                                                                  int
	Revision                                                                      uint64
}
type backend struct {
	inspect  func() []string
	openIP   func(string) error
	stopIP   func()
	run      runner
	validate func(context.Context, []incoming) error
	probe    func(context.Context, []target, func(string, int))
	download func(context.Context, Group, []Spec) (parsed, Usage, error)
	save     func(Library) error
	copy     func(context.Context, string) error
	app      func(context.Context) string
	database func(context.Context) (snapshot, error)
}
type pending struct {
	group       string
	nodes       parsed
	usage       Usage
	description string
}
type Controller struct {
	mu                                  sync.Mutex
	store                               backend
	lib                                 Library
	revision                            uint64
	state, message, job, notice, picked string
	sequence                            uint64
	cancel, halt, importCancel          context.CancelFunc
	wg                                  sync.WaitGroup
	closed                              bool
	total, done                         int
	latency                             map[string]int
	pending                             *pending
}

func newController(b backend, l Library) *Controller {
	c := &Controller{store: b, lib: l, state: "off", revision: 1, latency: map[string]int{}}
	ctx, cancel := context.WithCancel(context.Background())
	c.halt = cancel
	c.wg.Go(func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				c.auto(now)
			}
		}
	})
	return c
}
func (c *Controller) Close() {
	c.mu.Lock()
	c.closed = true
	if c.store.stopIP != nil {
		c.store.stopIP()
	}
	c.halt()
	if c.importCancel != nil {
		c.importCancel()
	}
	if c.cancel != nil {
		c.cancel()
	}
	c.mu.Unlock()
	c.wg.Wait()
}
func (c *Controller) AllowsLink() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state == "off" || c.lib.Policy.Selective && c.lib.Policy.LocalLink
}
func (c *Controller) setNotice(s string) { c.notice = s; c.sequence++ }
func (c *Controller) update(l Library) bool {
	if !l.valid() || c.store.save(l) != nil {
		return false
	}
	updated := make(map[string]Node, len(l.Nodes))
	for _, n := range l.Nodes {
		updated[n.ID] = n
	}
	for _, old := range c.lib.Nodes {
		if _, ok := c.latency[old.ID]; !ok {
			continue
		}
		n, exists := updated[old.ID]
		if !exists || !slices.Equal(c.lib.path(old), l.path(n)) {
			delete(c.latency, old.ID)
		}
	}
	c.lib = l
	c.revision++
	return true
}
func (c *Controller) view(rev uint64) obj {
	data := obj{"ok": true, "state": c.state, "message": c.message, "job": c.job, "total": c.total, "done": c.done, "notice": c.notice, "sequence": c.sequence, "revision": c.revision, "picked": c.picked}
	if c.pending != nil {
		data["pending"] = c.pending.description
	}
	if rev == 0 {
		data["packs"] = packs
	}
	if rev == c.revision {
		return data
	}
	nodes := make([]obj, 0, len(c.lib.Nodes))
	groups := make([]obj, 0, len(c.lib.Groups))
	for _, g := range c.lib.Groups {
		groups = append(groups, obj{"id": g.ID, "name": g.Name, "subscription": g.URL != "", "disabled": g.Disabled, "hours": g.Hours, "previous": g.Previous, "next": g.Next, "viaNode": g.ViaNode, "updated": g.Updated, "failed": g.Failed, "usage": g.Usage, "customAgent": g.Agent != ""})
	}
	for _, n := range c.lib.Nodes {
		path := c.lib.path(n)
		nodes = append(nodes, obj{"id": n.ID, "name": n.title(), "group": n.Group, "favorite": n.Favorite, "protocol": n.Spec.Protocol, "network": n.Spec.Network, "security": n.Spec.Security, "ms": c.latency[n.ID], "issue": unsupported(path[len(path)-1]), "hops": len(path)})
	}
	data["nodes"] = nodes
	data["groups"] = groups
	data["selected"] = c.lib.Selected
	data["policy"] = c.lib.Policy
	scenes := []obj{{"id": c.lib.SceneID, "name": c.lib.SceneName}}
	for _, s := range c.lib.Saved {
		scenes = append(scenes, obj{"id": s.ID, "name": s.Name})
	}
	data["scenes"] = scenes
	data["icon"] = c.lib.Icon
	return data
}
func ok(msg string) obj   { return obj{"ok": true, "result": msg} }
func fail(msg string) obj { return obj{"ok": false, "error": msg} }

const invalidAction = "请检查输入、所选分组或代理链。原有设置已保留。"
const busy = "请先关闭代理或等待当前任务完成。"
const noWrite = "未能安全保存，请检查钥匙串和磁盘权限。"

func (c *Controller) commit(l Library, msg string) obj {
	if !l.valid() {
		return fail(invalidAction)
	}
	if !c.update(l) {
		return fail(noWrite)
	}
	return ok(msg)
}
func (c *Controller) begin(name string, do func(context.Context) string) {
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.job = name
	c.total = 0
	c.done = 0
	c.wg.Go(func() {
		defer cancel()
		message := do(ctx)
		c.mu.Lock()
		defer c.mu.Unlock()
		if ctx.Err() != nil {
			message = "任务已停止"
		}
		c.job = ""
		c.cancel = nil
		c.setNotice(message)
	})
}
func (c *Controller) start(stopLink func()) obj {
	n := c.lib.node(c.lib.Selected)
	if n == nil {
		return fail("请先到节点页选用一个节点。")
	}
	path := c.lib.path(*n)
	if reason := unsupported(path[len(path)-1]); reason != "" {
		return fail(reason + "，请更换节点。")
	}
	policy := c.lib.Policy
	if c.store.stopIP != nil {
		c.store.stopIP()
	}
	if !policy.Selective || !policy.LocalLink {
		stopLink()
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.state = "starting"
	c.message = "正在检查当前网络…"
	c.wg.Go(func() {
		defer cancel()
		msg := c.store.run(ctx, path, policy, func(phase, message string) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if ctx.Err() == nil {
				if phase == "paused" && c.store.stopIP != nil {
					c.store.stopIP()
				}
				c.state = phase
				c.message = message
			}
		})
		c.mu.Lock()
		defer c.mu.Unlock()
		if ctx.Err() != nil {
			msg = ""
		}
		c.cancel = nil
		if c.store.stopIP != nil {
			c.store.stopIP()
		}
		c.state = "off"
		c.message = msg
		if msg != "" {
			c.setNotice(msg)
		}
	})
	return ok("")
}
func (c *Controller) stop() {
	if c.state != "off" {
		c.state = "stopping"
		if c.store.stopIP != nil {
			c.store.stopIP()
		}
		c.message = "正在释放临时网络设置…"
		if c.cancel != nil {
			c.cancel()
		}
	}
}
func (c *Controller) StopProxy() { c.mu.Lock(); defer c.mu.Unlock(); c.stop() }
func (c *Controller) Phase() string {
	if !c.mu.TryLock() {
		return ""
	}
	defer c.mu.Unlock()
	return c.state
}

// Handle is called after dashboard origin and session checks. Avoid leaking
// parser, HTTP, file system or engine errors back to the browser.
func (c *Controller) Handle(raw []byte, stopLink func()) map[string]any {
	var q action
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) > 8<<20 || !json.Valid(raw) || dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || len(q.IDs) > 10000 || len(q.Text) > maxImport {
		return fail("请求格式不正确或文件过大。")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return fail("CakeNet 已退出。")
	}
	switch q.Op {
	case "view":
		return c.view(q.Revision)
	case "stop":
		c.stop()
		return ok("")
	case "cancel":
		if c.job != "" && c.cancel != nil {
			c.cancel()
		}
		return ok("")
	case "inspect":
		lines := []string{"节点库 · 已解密载入", "分流设置 · 已校验"}
		if c.store.inspect != nil {
			lines = append(lines, c.store.inspect()...)
		}
		return obj{"ok": true, "lines": lines}
	case "details":
		n := c.lib.node(q.ID)
		if n == nil || !q.Confirm || !c.lib.manual(n.Group) {
			return fail(invalidAction)
		}
		return obj{"ok": true, "host": n.Spec.Host, "port": n.Spec.Port, "sni": n.Spec.SNI, "cipher": n.Spec.Cipher, "auth": n.Spec.User != "" || n.Spec.Secret != ""}
	case "testIP":
		if !q.Confirm || c.state != "on" && c.state != "off" || c.store.openIP == nil || c.store.openIP(q.ID) != nil {
			return fail("无法打开独立窗口。请使用默认浏览器，或检查 Chrome、Edge、Brave 和 Chromium 安装与签名。")
		}
		return ok("")
	case "preview":
		exit, why, e := c.lib.Policy.preview(q.Text, q.App)
		if e != nil {
			return fail("请输入有效的网址、IP、应用名或应用路径。")
		}
		return obj{"ok": true, "exit": exit, "reason": why}
	case "addresses":
		if !q.Confirm {
			return fail(invalidAction)
		}
		hosts := map[string]string{}
		for _, n := range c.lib.Nodes {
			hosts[n.ID] = n.Spec.Host
		}
		return obj{"ok": true, "addresses": hosts}
	case "search":
		if q.Text == "" || !clean(q.Text, 512) {
			return fail(invalidAction)
		}
		ids := []string{}
		for _, n := range c.lib.Nodes {
			if strings.Contains(strings.ToLower(n.Spec.Host), strings.ToLower(q.Text)) {
				ids = append(ids, n.ID)
			}
		}
		return obj{"ok": true, "matches": ids}
	}
	if c.importCancel != nil {
		return fail("正在合并 Windows 节点，请稍候。")
	}
	if c.job != "" || c.state != "off" {
		return fail(busy)
	}
	if c.pending != nil {
		if q.Op != "review" {
			return fail("请先确认或取消待处理的订阅变更。")
		}
		p := c.pending
		c.pending = nil
		if !q.Confirm {
			return ok("已保留原节点")
		}
		l := c.lib.clone()
		l.refresh(p.group, p.nodes, p.usage)
		return c.commit(l, "已更新订阅")
	}
	if q.Revision != 0 && q.Revision != c.revision {
		return fail("列表已经变化，请刷新后再操作。")
	}
	switch q.Op {
	case "start":
		if !q.Confirm {
			return fail("请先确认代理范围和系统授权。")
		}
		return c.start(stopLink)
	case "connection", "import", "replace", "manual", "database", "validate", "choose", "copy", "probe":
		return c.nodeJob(q)
	case "favorite", "remove", "alias", "move":
		return c.editNodes(q)
	case "group", "dropGroup", "refresh":
		return c.editGroup(q)
	case "newScene", "renameScene", "switchScene", "dropScene", "icon":
		return c.preference(q)
	case "scope", "preset", "reset", "rule", "dropRule", "toggleRule":
		return c.editPolicy(q)
	case "pick":
		c.picked = ""
		c.begin("pick", func(ctx context.Context) string {
			value := appName(c.store.app(ctx))
			c.mu.Lock()
			defer c.mu.Unlock()
			c.picked = value
			if value == "" {
				return "未选择应用"
			}
			return ""
		})
		return ok("")
	}
	return fail(invalidAction)
}
func (c *Controller) editPolicy(q action) obj {
	l := c.lib.clone()
	p := &l.Policy
	switch q.Op {
	case "scope":
		if q.Selective && !p.Initialized {
			p.Initialized = true
			for _, r := range p.Strict {
				if r.Exit == "deny" {
					p.Split = append(p.Split, r)
				}
			}
		}
		p.Selective = q.Selective
		p.LocalLink = q.LocalLink
	case "reset":
		p.Groups = recommended()
	case "preset":
		if !p.Selective {
			return fail(invalidAction)
		}
		p.Groups = slices.DeleteFunc(p.Groups, func(id string) bool { return q.ID == id })
		if !q.Disabled {
			p.Groups = append(p.Groups, q.ID)
		}
	default:
		list := p.rules()
		rules := *list
		if q.Op == "rule" {
			rule, e := normalizeRule(q.Rule)
			if e != nil {
				return fail("请输入应用名、完整域名、*.example.com 或 IPv4 网段。")
			}
			if q.Index == -1 {
				rules = append(rules, rule)
			} else if q.Index >= 0 && q.Index < len(rules) {
				rules[q.Index] = rule
			} else {
				return fail(invalidAction)
			}
		} else {
			if q.Index < 0 || q.Index >= len(rules) {
				return fail(invalidAction)
			}
			if q.Op == "dropRule" {
				rules = slices.Delete(rules, q.Index, q.Index+1)
			} else {
				rules[q.Index].Disabled = q.Disabled
			}
		}
		*list = rules
	}
	return c.commit(l, "")
}
func (c *Controller) editNodes(q action) obj {
	l := c.lib.clone()
	n := l.node(q.ID)
	switch q.Op {
	case "alias", "favorite":
		if n == nil {
			return fail(invalidAction)
		}
		if q.Op == "favorite" {
			n.Favorite = q.Favorite
		} else {
			n.Alias = strings.TrimSpace(q.Name)
		}
	case "move", "remove":
		ids := map[string]bool{}
		for _, id := range q.IDs {
			ids[id] = true
		}
		if len(ids) == 0 {
			return fail(invalidAction)
		}
		if q.Op == "move" && !l.manual(q.Group) {
			return fail("请选择手动分组。")
		}
		count := 0
		for i, item := range l.Nodes {
			if !ids[item.ID] {
				continue
			}
			count++
			if q.Op == "remove" {
				if !q.Confirm || l.inUse(item.ID) {
					return fail("请先改选其他节点或解除代理链引用。")
				}
			} else {
				if !l.manual(item.Group) {
					return fail("订阅节点由分组维护，不能手动移出。")
				}
				l.Nodes[i].Group = q.Group
				l.Nodes[i].Source = ""
			}
		}
		if count != len(ids) {
			return fail(invalidAction)
		}
		if q.Op == "remove" {
			l.Nodes = slices.DeleteFunc(l.Nodes, func(item Node) bool { return ids[item.ID] })
		}
	}
	return c.commit(l, "")
}
func (l Library) manual(id string) bool { g := l.group(id); return id == "" || g != nil && g.URL == "" }
