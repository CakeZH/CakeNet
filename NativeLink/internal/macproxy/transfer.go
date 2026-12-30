package macproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"cakenet.local/link/internal/librarysync"
)

// An explicit, narrow schema across the two clients. No selected node, rule,
// raw Xray fragment, auto-refresh timer, path or key is transferable.
type windowsGroup struct {
	ID, Name, URL, Agent, Previous, Next string
	Disabled, ViaNode                    bool
}
type windowsNode struct {
	ID, Group, Name, Alias string
	Favorite               bool
	Spec                   Spec
}
type windowsBook struct {
	groups []windowsGroup
	nodes  []windowsNode
}

var winID = regexp.MustCompile("^[0-9a-f]{32}$")
var peerID = regexp.MustCompile("^[0-9a-f]{64}$")

func readCollection[T any](d *json.Decoder, count int) ([]T, error) {
	t, e := d.Token()
	if e != nil || t != json.Delim('[') {
		return nil, errInput
	}
	items := make([]T, count)
	for i := range items {
		if !d.More() || d.Decode(&items[i]) != nil {
			return nil, errInput
		}
	}
	t, e = d.Token()
	if e != nil || t != json.Delim(']') {
		return nil, errInput
	}
	return items, nil
}
func decodeBook(meta librarysync.Info, raw []byte) (windowsBook, error) {
	var w windowsBook
	if !meta.Valid() || len(raw) != meta.Size || !utf8.Valid(raw) {
		return w, errInput
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if tok, e := d.Token(); e != nil || tok != json.Delim('{') {
		return w, errInput
	}
	version := 0
	for d.More() {
		k, e := d.Token()
		if e != nil {
			return w, errInput
		}
		switch k {
		case "version":
			if version != 0 || d.Decode(&version) != nil || version != 1 {
				return w, errInput
			}
		case "groups":
			if w.groups != nil {
				return w, errInput
			}
			w.groups, e = readCollection[windowsGroup](d, meta.Groups)
		case "nodes":
			if w.nodes != nil {
				return w, errInput
			}
			w.nodes, e = readCollection[windowsNode](d, meta.Nodes)
		default:
			return w, errInput
		}
		if e != nil {
			return w, errInput
		}
	}
	if t, e := d.Token(); e != nil || t != json.Delim('}') || version != 1 || w.groups == nil || w.nodes == nil {
		return w, errInput
	}
	if _, e := d.Token(); e != io.EOF {
		return w, errInput
	}
	feeds := map[string]bool{}
	groups := map[string]windowsGroup{}
	for _, g := range w.groups {
		if !winID.MatchString(g.ID) || groups[g.ID].ID != "" || !agentOK(g.Agent) || g.Name == "" || safeTitle(g.Name, "") != g.Name {
			return w, errInput
		}
		if g.URL != "" {
			if !validURL(g.URL) || feeds[g.URL] {
				return w, errInput
			}
			feeds[g.URL] = true
		}
		groups[g.ID] = g
	}
	if len(feeds) != meta.Feeds {
		return w, errInput
	}
	nodes := map[string]string{}
	for i, n := range w.nodes {
		_, exists := nodes[n.ID]
		if !winID.MatchString(n.ID) || exists || n.Group != "" && groups[n.Group].ID == "" || n.Name == "" || safeTitle(n.Name, "") != n.Name || safeTitle(n.Alias, "") != n.Alias {
			return w, errInput
		}
		spec, e := n.Spec.checked()
		if e != nil {
			return w, errInput
		}
		w.nodes[i].Spec = spec
		nodes[n.ID] = n.Group
	}
	for _, g := range w.groups {
		if g.Previous != "" && g.Previous == g.Next {
			return w, errInput
		}
		for _, ref := range []string{g.Previous, g.Next} {
			if ref == "" {
				continue
			}
			key, ok := nodes[ref]
			parent := groups[key]
			if !ok || key == g.ID || parent.Previous != "" || parent.Next != "" {
				return w, errInput
			}
		}
	}
	return w, nil
}

func distinctName(name string, used map[string]bool) string {
	base := []rune(name)
	for i := 2; used[strings.ToLower(name)]; i++ {
		suffix := " (" + strconv.Itoa(i) + ")"
		name = string(base[:min(len(base), 110-len(suffix))]) + suffix
	}
	used[strings.ToLower(name)] = true
	return name
}

// Additive, idempotent merge. Match subscriptions only on the complete URL
// and manual groups only on the pinned sender plus its stable group ID.
// Equality of a display name or a host is never sufficient.
func (w windowsBook) merge(peer string, l *Library) (librarysync.Stats, []incoming, error) {
	var result librarysync.Stats
	known := map[string]string{}
	used := map[string]bool{}
	for _, g := range l.Groups {
		used[strings.ToLower(g.Name)] = true
		k := first(g.URL, g.Source)
		if k != "" {
			if known[k] != "" {
				known[k] = "ambiguous"
			} else {
				known[k] = g.ID
			}
		}
	}
	mapped := map[string]string{}
	fresh := map[string]bool{}
	for _, g := range w.groups {
		source := "win:" + peer + ":" + g.ID
		id := known[first(g.URL, source)]
		if id == "ambiguous" {
			return result, nil, librarysync.ErrConflict
		}
		if id == "" {
			id = rand.Text()
			fresh[id] = true
			group := Group{ID: id, Name: distinctName(g.Name, used), URL: g.URL, Agent: g.Agent, Disabled: g.Disabled, ViaNode: g.ViaNode, Source: source}
			l.Groups = append(l.Groups, group)
			result.NewGroups++
			if g.URL != "" {
				result.NewFeeds++
			}
		}
		mapped[g.ID] = id
	}
	type endpoint struct {
		group string
		spec  Spec
	}
	seen := map[endpoint]string{}
	for _, n := range l.Nodes {
		seen[endpoint{n.Group, n.Spec}] = n.ID
	}
	refs := map[string]string{}
	var checks []incoming
	for _, n := range w.nodes {
		group := mapped[n.Group]
		key := endpoint{group, n.Spec}
		id := seen[key]
		if id == "" {
			id = rand.Text()
			seen[key] = id
			l.Nodes = append(l.Nodes, Node{ID: id, Group: group, Name: n.Name, Alias: n.Alias, Favorite: n.Favorite, Spec: n.Spec})
			result.Added++
			checks = append(checks, incoming{Name: n.Name, Spec: n.Spec})
		}
		refs[n.ID] = id
	}
	for _, g := range w.groups {
		dst := l.group(mapped[g.ID])
		before, after := refs[g.Previous], refs[g.Next]
		if fresh[dst.ID] {
			dst.Previous, dst.Next = before, after
		} else if dst.Previous != before || dst.Next != after {
			// Never silently send credentials via a different existing proxy chain.
			return result, nil, librarysync.ErrConflict
		}
	}
	if !l.valid() {
		return result, nil, librarysync.ErrInput
	}
	return result, checks, nil
}
func (c *Controller) canMerge() bool {
	return !c.closed && c.job == "" && c.pending == nil && c.store.validate != nil && c.store.save != nil &&
		(c.state == "off" || c.state == "on" && c.lib.Policy.Selective && c.lib.Policy.LocalLink)
}
func (c *Controller) CanReceive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.importCancel == nil && c.canMerge()
}

// Serialize with edits and scheduled jobs, but never hold the controller
// mutex while reading the peer or validating with the offline core.
func (c *Controller) MergeWindows(parent context.Context, peer string, meta librarysync.Info, raw []byte, permit func() bool) (librarysync.Stats, error) {
	var empty librarysync.Stats
	if !peerID.MatchString(peer) || permit == nil {
		return empty, librarysync.ErrInput
	}
	c.mu.Lock()
	if c.importCancel != nil || !c.canMerge() || parent.Err() != nil {
		c.mu.Unlock()
		return empty, librarysync.ErrBusy
	}
	ctx, stop := context.WithCancel(parent)
	c.importCancel = stop
	c.wg.Add(1)
	rev := c.revision
	l := c.lib.clone()
	c.mu.Unlock()
	defer func() {
		stop()
		c.mu.Lock()
		c.importCancel = nil
		c.mu.Unlock()
		c.wg.Done()
	}()
	book, e := decodeBook(meta, raw)
	if e != nil {
		return empty, librarysync.ErrInput
	}
	stats, checks, e := book.merge(peer, &l)
	if e != nil {
		return empty, e
	}
	if len(checks) > 0 && c.store.validate(ctx, checks) != nil {
		return empty, librarysync.ErrInput
	}
	if ctx.Err() != nil || !permit() {
		return empty, context.Canceled
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil || c.revision != rev || !c.canMerge() {
		return empty, librarysync.ErrBusy
	}
	if stats.Added+stats.NewGroups > 0 && !c.update(l) {
		return empty, librarysync.ErrSave
	}
	return stats, nil
}
