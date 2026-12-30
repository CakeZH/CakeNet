package macproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cakenet.local/link/internal/librarysync"
)

const firstWindows = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func winFixture(t *testing.T) (obj, librarysync.Info) {
	t.Helper()
	gid := strings.Repeat("b", 32)
	m := strings.Repeat("c", 32)
	id := strings.Repeat("d", 32)
	node := func(k, name, group string, n int) obj {
		return obj{"id": k, "name": name, "group": group, "alias": "自用 " + name, "favorite": true, "spec": obj{"protocol": "socks", "host": "edge.example.test", "user": "test", "secret": fmt.Sprintf("test-private-%d", n), "port": 8443}}
	}
	return obj{
		"version": 1,
		"groups": []obj{
			{"id": gid, "name": "更新", "url": "https://subs.example.test/transfer-private", "agent": "fixture/1", "viaNode": true, "previous": id},
			{"id": m, "name": "手动", "disabled": true},
		},
		"nodes": []obj{node(id, "入口", m, 1), node(strings.Repeat("e", 32), "中间", gid, 2), node(strings.Repeat("f", 32), "独立", "", 3)},
	}, librarysync.Info{Nodes: 3, Groups: 2, Feeds: 1}
}
func wireBook(t *testing.T, packet obj, info librarysync.Info) (librarysync.Info, []byte) {
	t.Helper()
	raw, e := json.Marshal(packet)
	if e != nil {
		t.Fatal(e)
	}
	info.Size = len(raw)
	return info, raw
}
func allow() bool { return true }
func TestEncryptedAdditiveMergeWhileOn(t *testing.T) {
	p, info := winFixture(t)
	info, raw := wireBook(t, p, info)
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	vault, l, e := OpenVault(dir, key)
	if e != nil {
		t.Fatal(e)
	}
	spec, e := (Spec{Protocol: "socks", Host: "edge.example.test", Port: 8443, User: "test", Secret: "test-private-3"}).checked()
	if e != nil {
		t.Fatal(e)
	}
	original := Node{ID: rand.Text(), Name: "已在使用", Alias: "本地别名", Spec: spec}
	l.Selected = original.ID
	l.Nodes = append(l.Nodes, original)
	l.Policy.Selective = true
	l.Policy.LocalLink = true
	l.Groups = append(l.Groups, Group{ID: rand.Text(), Name: "手动"})
	saves, checked := 0, 0
	b := stubBackend()
	b.validate = func(ctx context.Context, n []incoming) error { checked += len(n); return nil }
	b.save = func(l Library) error { saves++; return vault.save(l) }
	c := newController(b, l)
	defer c.Close()
	c.latency[original.ID] = 31
	success(t, c, "start", obj{"confirm": true})
	waitState(t, c, "on")
	if !c.CanReceive() {
		t.Fatal("selective link should permit a merge")
	}
	res, e := c.MergeWindows(t.Context(), firstWindows, info, raw, allow)
	if e != nil || res.Added != 2 || res.NewGroups != 2 || res.NewFeeds != 1 || checked != 2 || saves != 1 {
		t.Fatal(res, e)
	}
	if c.Phase() != "on" || c.lib.Selected != original.ID || c.lib.Nodes[0] != original || c.latency[original.ID] != 31 || !reflect.DeepEqual(l.Policy, c.lib.Policy) {
		t.Fatal("changed live state")
	}
	target := c.lib.Groups[1]
	if c.lib.Groups[2].Name != "手动 (2)" || target.Previous != c.lib.Nodes[1].ID || target.Hours != 0 || !target.ViaNode || target.Agent != "fixture/1" || c.lib.Nodes[2].Alias != "自用 中间" || !c.lib.Nodes[2].Favorite || len(c.lib.path(c.lib.Nodes[2])) != 2 {
		t.Fatal("incomplete group, alias, chain or safety defaults")
	}
	sealed, _ := os.ReadFile(filepath.Join(dir, VaultFile))
	ui, _ := json.Marshal(success(t, c, "view", nil))
	for _, marker := range []string{"test-private", "transfer-private", "edge.example.test", "fixture/1", firstWindows} {
		if bytes.Contains(sealed, []byte(marker)) || bytes.Contains(ui, []byte(marker)) {
			t.Fatal("credential or metadata leak")
		}
	}
	_, local, e := OpenVault(dir, key)
	if e != nil || len(local.Nodes) != 3 || len(local.Groups) != 3 {
		t.Fatal("reopen")
	}
	res, e = c.MergeWindows(t.Context(), firstWindows, info, raw, allow)
	if e != nil || res != (librarysync.Stats{}) || saves != 1 || checked != 2 {
		t.Fatal("repeat was not a no-op", res, e)
	}
	// Changed credentials are distinct; never overwrite the prior local entry.
	p["nodes"].([]obj)[1]["spec"].(obj)["secret"] = "fixture-changed"
	info, raw = wireBook(t, p, info)
	res, e = c.MergeWindows(t.Context(), firstWindows, info, raw, allow)
	if e != nil || res.Added != 1 || res.NewGroups != 0 || len(c.lib.Nodes) != 4 || c.lib.Nodes[2].Spec.Secret != "test-private-2" {
		t.Fatal("credential collision")
	}
}
func TestNoPartialWritesFromWindows(t *testing.T) {
	for _, bad := range []string{"count", "feed-count", "version", "row", "agent", "uri", "id", "loop", "dangling", "raw", "private-feed", "schedule", "invalid-spec", "not-json", "cancel", "disk", "validation", "stale", "busy", "full", "pending", "conflict", "identity", "closed"} {
		t.Run(bad, func(t *testing.T) {
			p, info := winFixture(t)
			g := p["groups"].([]obj)[0]
			nodes := p["nodes"].([]obj)
			base := empty()
			b := stubBackend()
			var saves atomic.Int32
			b.save = func(Library) error { saves.Add(1); return nil }
			permit := allow
			peer := firstWindows
			switch bad {
			case "count":
				info.Nodes--
			case "feed-count":
				info.Feeds = 0
			case "version":
				p["version"] = 2
			case "row":
				nodes[0]["name"] = "https://creds.invalid"
			case "agent":
				g["agent"] = "no\nheader"
			case "uri":
				g["url"] = "http://net.test"
			case "private-feed":
				g["url"] = "https://127.0.0.1/test"
			case "id":
				nodes[1]["id"] = nodes[0]["id"]
			case "loop":
				g["previous"] = nodes[1]["id"]
			case "dangling":
				nodes[0]["group"] = strings.Repeat("9", 32)
			case "raw":
				nodes[0]["spec"].(obj)["outbounds"] = []obj{{"protocol": "freedom"}}
			case "invalid-spec":
				nodes[1]["spec"].(obj)["port"] = 0
			case "schedule":
				g["hours"] = 1
			case "cancel":
				permit = func() bool { return false }
			case "disk":
				b.save = func(Library) error { return errVault }
			case "validation":
				b.validate = func(context.Context, []incoming) error { return errInput }
			case "identity":
				peer = "not a fingerprint"
			case "conflict":
				base.Groups = append(base.Groups, Group{ID: rand.Text(), Name: "原有", URL: g["url"].(string)})
			}
			info, raw := wireBook(t, p, info)
			if bad == "not-json" {
				raw = raw[:len(raw)-1]
				info.Size--
			}
			ctl := newController(b, base)
			defer ctl.Close()
			ctl.mu.Lock()
			switch bad {
			case "busy":
				ctl.job = "refresh"
			case "full":
				ctl.state = "on"
			case "pending":
				ctl.pending = &pending{}
			case "stale":
				ctl.state = "paused"
			case "closed":
				ctl.closed = true
			}
			ctl.mu.Unlock()
			_, e := ctl.MergeWindows(t.Context(), peer, info, raw, permit)
			if e == nil || saves.Load() != 0 || !reflect.DeepEqual(base, ctl.lib) {
				t.Fatal("changed library on failure", bad)
			}
			if bad == "conflict" && !errors.Is(e, librarysync.ErrConflict) {
				t.Fatal("no chain conflict notice")
			}
		})
	}
}
func TestTransferSerializesWithEdits(t *testing.T) {
	p, info := winFixture(t)
	info, raw := wireBook(t, p, info)
	start := make(chan struct{})
	b := stubBackend()
	b.validate = func(ctx context.Context, items []incoming) error { close(start); <-ctx.Done(); return ctx.Err() }
	c := newController(b, empty())
	defer c.Close()
	finished := make(chan error, 1)
	go func() { _, e := c.MergeWindows(t.Context(), firstWindows, info, raw, allow); finished <- e }()
	select {
	case <-start:
	case <-time.After(3 * time.Second):
		t.Fatal("validation never started")
	}
	if c.CanReceive() || ask(t, c, "favorite", nil)["ok"] != false {
		t.Fatal("mutation during validation")
	}
	if _, e := c.MergeWindows(t.Context(), firstWindows, info, raw, allow); !errors.Is(e, librarysync.ErrBusy) {
		t.Fatal("second transfer")
	}
	c.Close()
	if <-finished == nil || len(c.lib.Nodes) != 0 {
		t.Fatal("shutdown committed a partial write")
	}
}
