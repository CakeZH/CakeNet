package macproxy

import (
	"crypto/rand"
	"slices"
	"strings"
	"unicode/utf8"
)

func (c *Controller) preference(q action) obj {
	l := c.lib.clone()
	here := scene{l.SceneID, l.SceneName, l.Policy}
	use := func(s scene) { l.SceneID = s.ID; l.SceneName = s.Name; l.Policy = s.Policy }
	name := strings.TrimSpace(q.Name)
	if utf8.RuneCountInString(name) > 30 {
		return fail("场景名称最多 30 个字。")
	}
	switch q.Op {
	case "icon":
		l.Icon = q.ID
	case "renameScene":
		l.SceneName = name
	case "newScene":
		if len(l.Saved) >= 19 {
			return fail("最多保存 20 个场景。")
		}
		p := Policy{Groups: recommended()}
		if q.ID != "" {
			if q.ID == l.SceneID {
				p = l.Policy
			} else {
				i := slices.IndexFunc(l.Saved, func(s scene) bool { return s.ID == q.ID })
				if i < 0 {
					return fail(invalidAction)
				}
				p = l.Saved[i].Policy
			}
		}
		l.Saved = append(l.Saved, here)
		use(scene{rand.Text(), name, p})
	case "dropScene":
		if !q.Confirm || len(l.Saved) == 0 {
			return fail("至少保留一个场景。")
		}
		use(l.Saved[0])
		l.Saved = l.Saved[1:]
	case "switchScene":
		idx := slices.IndexFunc(l.Saved, func(s scene) bool { return s.ID == q.ID })
		if idx < 0 {
			return fail(invalidAction)
		}
		use(l.Saved[idx])
		l.Saved[idx] = here
	default:
		return fail(invalidAction)
	}
	if !l.valid() {
		return fail("请输入不重复的场景名称，或检查设置。")
	}
	return c.commit(l, "")
}
func (s Spec) edit(change Spec, remove bool) (Spec, error) {
	host := normalizedHost(change.Host)
	auth := s.Protocol == "socks" || s.Protocol == "http"
	if remove {
		if !auth || change.User != "" || change.Secret != "" {
			return Spec{}, errInput
		}
		s.User = ""
		s.Secret = ""
	}
	if s.Security == "none" {
		change.SNI = s.SNI
	}
	if s.Host != host || s.Port != change.Port || s.SNI != change.SNI || change.User != "" && change.User != s.User {
		if s.Secret != "" && change.Secret == "" || s.User != "" && change.User == "" {
			return Spec{}, errInput
		}
	}
	s.Host = host
	s.Port = change.Port
	s.SNI = change.SNI
	s.Secret = first(change.Secret, s.Secret)
	if auth {
		s.User = first(change.User, s.User)
	}
	if s.Protocol == "vmess" || s.Protocol == "shadowsocks" {
		s.Cipher = change.Cipher
	}
	return s.checked()
}
