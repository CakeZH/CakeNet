package macproxy

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"time"
)

func (c *Controller) nodeJob(q action) obj {
	if q.Op == "probe" {
		if !q.Confirm {
			return fail("请先确认发出延迟测试请求。")
		}
		var jobs []target
		for _, n := range c.lib.Nodes {
			if q.ID == "" || n.ID == q.ID {
				jobs = append(jobs, target{n.ID, c.lib.path(n)})
			}
		}
		if len(jobs) == 0 {
			return fail("请先导入节点。")
		}
		c.begin("probe", func(ctx context.Context) string {
			c.store.probe(ctx, jobs, func(id string, ms int) {
				c.mu.Lock()
				defer c.mu.Unlock()
				if ctx.Err() == nil {
					c.latency[id] = ms
					c.done++
					c.revision++
				}
			})
			c.mu.Lock()
			defer c.mu.Unlock()
			count := 0
			for _, v := range jobs {
				if c.latency[v.ID] > 0 {
					count++
				}
			}
			return fmt.Sprintf("%d / %d 个节点测试通过", count, len(jobs))
		})
		c.total = len(jobs)
		return ok("")
	}
	l := c.lib.clone()
	n := l.node(q.ID)
	switch q.Op {
	case "choose", "validate", "copy", "replace", "connection":
		if n == nil {
			return fail(invalidAction)
		}
		if q.Op == "choose" {
			path := l.path(*n)
			if x := unsupported(path[len(path)-1]); x != "" {
				return fail(x + "，可以保留和测试，请选用其他节点。")
			}
		}
		if (q.Op == "replace" || q.Op == "connection") && !l.manual(n.Group) {
			return fail("订阅节点请通过订阅更新。")
		}
	case "import", "manual":
		if !l.manual(q.Group) {
			return fail("请选择手动分组。")
		}
	case "database":
		if !q.Confirm {
			return fail("请先确认只读导入。")
		}
	}
	if q.Op == "connection" {
		spec, e := n.Spec.edit(q.Spec, q.Remove)
		if e != nil {
			return fail("请检查地址和认证信息。更换服务器、端口、SNI 或用户名时要重新填写凭据。")
		}
		n.Spec = spec
		n.Source = ""
	}
	if q.Op == "copy" && !q.Confirm {
		return fail("分享链接包含凭据，请先确认。")
	}
	c.begin(q.Op, func(ctx context.Context) string {
		if q.Op == "database" {
			snap, e := c.store.database(ctx)
			if e != nil {
				return "取消选择或不是支持的 v2rayN 数据库。"
			}
			count, links, e := snap.merge(&l)
			if e != nil || len(links) == 0 || !l.valid() || c.store.validate(ctx, links) != nil {
				return "未找到兼容节点或配置校验失败，已保留原库。"
			}
			return c.saveJob(ctx, l, fmt.Sprintf("已读取 %d 个节点，其中新增 %d 个，跳过 %d 条。未请求订阅。", len(links), count, snap.Skipped))
		}
		if q.Op == "copy" {
			link, e := n.Spec.link(n.title())
			if e != nil || c.store.copy(ctx, link) != nil {
				return "未复制。请检查协议是否支持无损分享。"
			}
			return "已复制含凭据的分享链接，使用后请清空剪贴板。"
		}
		if q.Op == "connection" || q.Op == "validate" || q.Op == "choose" {
			var check []incoming
			for _, s := range l.path(*n) {
				check = append(check, incoming{Spec: s})
			}
			if c.store.validate(ctx, check) != nil {
				return "节点未通过内核检查。"
			}
			if q.Op == "connection" {
				return c.saveJob(ctx, l, "已更新连接参数")
			}
			if q.Op == "validate" {
				return "节点已通过离线配置检查"
			}
			l.Selected = n.ID
			return c.saveJob(ctx, l, "已选用 "+n.title())
		}
		var p parsed
		var e error
		if q.Op == "manual" {
			item, err := makeItem(q.Name, q.Spec)
			e = err
			p.Items = []incoming{item}
		} else {
			p, e = parseLinks(q.Text)
		}
		if e != nil || q.Op == "replace" && (len(p.Items) != 1 || p.Duplicates+p.Rejected > 0) {
			return "没有识别到有效节点。请使用分享链接、Base64 列表，订阅网址请在分组中添加。"
		}
		if c.store.validate(ctx, p.Items) != nil {
			return "有节点未通过 Xray 检查，原库已保留。"
		}
		if q.Op == "replace" {
			n.Spec = p.Items[0].Spec
			n.Name = p.Items[0].Name
			n.Source = ""
			return c.saveJob(ctx, l, "已替换节点")
		}
		added := l.add(p, q.Group)
		return c.saveJob(ctx, l, stats(added, p.Rejected, p.Duplicates+len(p.Items)-added))
	})
	return ok("")
}
func (c *Controller) saveJob(ctx context.Context, l Library, msg string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil {
		return ""
	}
	if !c.update(l) {
		return noWrite
	}
	return msg
}
func (c *Controller) editGroup(q action) obj {
	if q.Op == "refresh" {
		if !q.Confirm {
			return fail("请先确认访问订阅服务器。")
		}
		var ids []string
		for _, g := range c.lib.Groups {
			if g.URL != "" && (g.ID == q.ID || q.ID == "" && !g.Disabled) {
				ids = append(ids, g.ID)
			}
		}
		if len(ids) == 0 {
			return fail("没有可更新的订阅。")
		}
		c.refresh(ids, false)
		return ok("")
	}
	l := c.lib.clone()
	if q.Op == "dropGroup" {
		if !q.Confirm || l.dropGroup(q.ID, q.Remove) != nil {
			return fail("无法移除，请先检查已选节点或代理链引用。")
		}
		return c.commit(l, "分组已移除")
	}
	var g *Group
	if q.ID == "" {
		l.Groups = append(l.Groups, Group{ID: rand.Text()})
		g = &l.Groups[len(l.Groups)-1]
	} else {
		g = l.group(q.ID)
		if g == nil {
			return fail(invalidAction)
		}
	}
	g.Name = strings.TrimSpace(q.Name)
	g.Previous = q.Previous
	g.Next = q.Next
	g.Disabled = q.Disabled
	g.Hours = q.Hours
	g.ViaNode = q.ViaNode
	if q.RemoveURL || q.URL != "" {
		if q.RemoveURL && q.URL != "" {
			return fail(invalidAction)
		}
		g.URL = strings.TrimSpace(q.URL)
		g.Updated = 0
		g.Attempt = 0
		g.Usage = Usage{}
		g.Failed = false
	}
	if q.Agent != "" || q.Remove {
		g.Agent = strings.TrimSpace(q.Agent)
	}
	if g.URL == "" {
		g.ViaNode = false
		g.Hours = 0
		g.Agent = ""
	}
	if g.URL != "" && !validURL(g.URL) {
		return fail("请填写有效的公网 HTTPS 订阅网址，不能包含用户名、密码或片段。")
	}
	if g.Hours > 0 && !q.Confirm {
		return fail("请先确认允许按设定间隔更新订阅。")
	}
	if g.ViaNode && l.Selected == "" {
		return fail("请先选择一个可用节点。")
	}
	result := c.commit(l, "分组已保存")
	if result["ok"] == true {
		result["id"] = g.ID
	}
	return result
}
func (c *Controller) auto(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.importCancel != nil || c.job != "" || c.pending != nil || c.state != "off" {
		return
	}
	var ids []string
	for _, g := range c.lib.Groups {
		if g.Hours > 0 && !g.Disabled && g.URL != "" && now.Unix()-max(g.Attempt, g.Updated) >= int64(g.Hours)*3600 {
			ids = append(ids, g.ID)
		}
	}
	if len(ids) > 0 {
		c.refresh(ids, true)
	}
}
func (c *Controller) refresh(ids []string, auto bool) {
	c.begin("refresh", func(ctx context.Context) string {
		count, kept, skipped := 0, 0, 0
		for _, id := range ids {
			c.mu.Lock()
			if ctx.Err() != nil {
				c.mu.Unlock()
				return ""
			}
			l := c.lib.clone()
			c.mu.Unlock()
			g := l.group(id)
			if g == nil {
				continue
			}
			var path []Spec
			if g.ViaNode {
				if n := l.node(l.Selected); n != nil {
					path = l.path(*n)
				}
			}
			p, u, e := c.store.download(ctx, *g, path)
			if e == nil && (len(p.Items) == 0 || c.store.validate(ctx, p.Items) != nil) {
				e = errInput
			}
			if ctx.Err() != nil {
				return ""
			}
			before := l.count(g.ID)
			risky := e == nil && (len(p.Items)*2 < before || p.Rejected > 0 && len(p.Items) < before)
			if risky && !auto {
				c.mu.Lock()
				c.pending = &pending{id, p, u, fmt.Sprintf("%s 将从 %d 个节点减少到 %d 个，另有 %d 条无法识别。要应用本组变更吗？其余未处理的订阅可稍后再次更新。", g.Name, before, len(p.Items), p.Rejected)}
				c.mu.Unlock()
				return "订阅变化较大，等待确认"
			}
			if e != nil || risky {
				g.Failed = true
				g.Attempt = time.Now().Unix()
			} else {
				kept += l.refresh(id, p, u)
				count++
				skipped += p.Rejected
			}
			c.mu.Lock()
			if ctx.Err() != nil {
				c.mu.Unlock()
				return ""
			}
			saved := c.update(l)
			c.done++
			c.mu.Unlock()
			if !saved {
				return noWrite
			}
		}
		msg := fmt.Sprintf("已更新 %d / %d 个订阅", count, len(ids))
		if count < len(ids) {
			msg += "，未成功的分组保留原节点"
		}
		if kept > 0 {
			msg += fmt.Sprintf("，保留 %d 个在用或收藏节点", kept)
		}
		if skipped > 0 {
			msg += fmt.Sprintf("，跳过 %d 条", skipped)
		}
		return msg
	})
	c.total = len(ids)
}
