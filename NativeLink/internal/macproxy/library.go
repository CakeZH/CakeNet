package macproxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type Node struct {
	ID, Name, Alias, Group, Source string
	Favorite                       bool
	Spec                           Spec
}

func (n Node) title() string { return first(n.Alias, n.Name) }

type Usage struct{ Used, Total, Expires int64 }
type Group struct {
	ID, Name, URL, Agent, Previous, Next, Source string
	Hours                                        int
	Disabled, ViaNode                            bool
	Updated, Attempt                             int64
	Usage                                        Usage
	Failed                                       bool
}
type scene struct {
	ID, Name string
	Policy   Policy
}
type Library struct {
	SceneID, SceneName, Icon string
	Saved                    []scene
	Version                  int
	Selected                 string
	Nodes                    []Node
	Groups                   []Group
	Policy                   Policy
}

func empty() Library {
	return Library{Version: 1, SceneID: rand.Text(), SceneName: "默认", Icon: "Ink", Policy: Policy{Groups: recommended()}}
}
func (l Library) clone() Library {
	l.Groups = slices.Clone(l.Groups)
	l.Saved = slices.Clone(l.Saved)
	l.Nodes = slices.Clone(l.Nodes)
	l.Policy.Groups = slices.Clone(l.Policy.Groups)
	l.Policy.Split = slices.Clone(l.Policy.Split)
	l.Policy.Strict = slices.Clone(l.Policy.Strict)
	return l
}
func (l Library) node(id string) *Node {
	for i := range l.Nodes {
		if l.Nodes[i].ID == id {
			return &l.Nodes[i]
		}
	}
	return nil
}
func (l Library) group(id string) *Group {
	for i := range l.Groups {
		if l.Groups[i].ID == id {
			return &l.Groups[i]
		}
	}
	return nil
}
func (l Library) path(n Node) []Spec {
	hops := []Spec{n.Spec}
	if g := l.group(n.Group); g != nil {
		if g.Previous != "" {
			hops = append(hops, l.node(g.Previous).Spec)
		}
		if g.Next != "" {
			hops = append([]Spec{l.node(g.Next).Spec}, hops...)
		}
	}
	return hops
}
func (l Library) inUse(id string) bool {
	if id == l.Selected {
		return true
	}
	for _, g := range l.Groups {
		if g.Previous == id || g.Next == id {
			return true
		}
	}
	return false
}
func (l Library) valid() bool {
	if !slices.Contains([]string{"Ink", "Cedar", "Clay", "Classic"}, l.Icon) || len(l.Saved) > 19 || len(l.SceneID) != 26 || l.SceneName == "" || safeTitle(l.SceneName, "") != l.SceneName {
		return false
	}
	names := map[string]bool{l.SceneName: true}
	sceneIDs := map[string]bool{l.SceneID: true}
	for _, s := range l.Saved {
		if !s.Policy.valid() || s.Name == "" || names[s.Name] || sceneIDs[s.ID] || len(s.ID) != 26 || safeTitle(s.Name, "") != s.Name {
			return false
		}
		names[s.Name] = true
		sceneIDs[s.ID] = true
	}
	if l.Version != 1 || len(l.Nodes) > 10000 || len(l.Groups) > 256 || !l.Policy.valid() {
		return false
	}
	groups := map[string]Group{}
	for _, g := range l.Groups {
		if len(g.ID) != 26 || groups[g.ID].ID != "" || g.Name == "" || safeTitle(g.Name, "") != g.Name || g.URL != "" && !validURL(g.URL) || !agentOK(g.Agent) || !clean(g.Source, 256) || g.Hours < 0 || g.Hours > 720 || g.Hours > 0 && g.URL == "" {
			return false
		}
		groups[g.ID] = g
	}
	nodes := map[string]string{}
	for _, n := range l.Nodes {
		if len(n.ID) != 26 || n.Name == "" || safeTitle(n.Name, "") != n.Name || safeTitle(n.Alias, "") != n.Alias || !clean(n.Source, 256) || n.Group != "" && groups[n.Group].ID == "" {
			return false
		}
		if _, seen := nodes[n.ID]; seen {
			return false
		}
		if s, e := n.Spec.checked(); e != nil || s != n.Spec {
			return false
		}
		nodes[n.ID] = n.Group
	}
	for _, g := range groups {
		if g.Previous != "" && g.Next == g.Previous {
			return false
		}
		for _, ref := range []string{g.Previous, g.Next} {
			if ref == "" {
				continue
			}
			id, ok := nodes[ref]
			other := groups[id]
			if !ok || id == g.ID || other.Previous != "" || other.Next != "" {
				return false
			}
		}
	}
	_, ok := nodes[l.Selected]
	return l.Selected == "" || ok
}
func (l *Library) add(p parsed, id string) int {
	seen := map[Spec]bool{}
	for _, n := range l.Nodes {
		if n.Group == id {
			seen[n.Spec] = true
		}
	}
	before := len(l.Nodes)
	for _, v := range p.Items {
		if seen[v.Spec] {
			continue
		}
		seen[v.Spec] = true
		l.Nodes = append(l.Nodes, Node{ID: rand.Text(), Name: v.Name, Spec: v.Spec, Group: id, Source: v.Source})
	}
	return len(l.Nodes) - before
}
func (l *Library) retained(g Group) string {
	if g.Previous == "" && g.Next == "" {
		return ""
	}
	name := safeTitle("保留 · "+g.Name, "保留的代理链")
	for _, t := range l.Groups {
		if t.URL == "" && t.ID != g.ID && t.Name == name && t.Previous == g.Previous && t.Next == g.Next {
			return t.ID
		}
	}
	group := Group{ID: rand.Text(), Name: name, Previous: g.Previous, Next: g.Next}
	l.Groups = append(l.Groups, group)
	return group.ID
}
func (l *Library) count(id string) int {
	n := 0
	for _, v := range l.Nodes {
		if v.Group == id {
			n++
		}
	}
	return n
}
func (l *Library) refresh(id string, p parsed, usage Usage) int {
	g := l.group(id)
	current := map[Spec]Node{}
	var others []Node
	for _, n := range l.Nodes {
		if n.Group == id {
			current[n.Spec] = n
		} else {
			others = append(others, n)
		}
	}
	for _, v := range p.Items {
		n, ok := current[v.Spec]
		if !ok {
			n = Node{ID: rand.Text(), Group: id, Spec: v.Spec}
		}
		n.Name = v.Name
		others = append(others, n)
		delete(current, v.Spec)
	}
	g.Updated = time.Now().Unix()
	g.Attempt = g.Updated
	g.Usage = usage
	g.Failed = false
	kept := 0
	for _, n := range l.Nodes {
		if n.Group != id {
			continue
		}
		if _, missing := current[n.Spec]; missing && (n.Favorite || l.inUse(n.ID)) {
			n.Group = l.retained(*g)
			n.Source = ""
			kept++
			others = append(others, n)
		}
	}
	l.Nodes = others
	return kept
}
func (l *Library) dropGroup(id string, remove bool) error {
	g := l.group(id)
	if g == nil {
		return errInput
	}
	keep := ""
	if l.count(id) > 0 && !remove {
		keep = l.retained(*g)
	}
	for _, n := range l.Nodes {
		if n.Group == id && remove && l.inUse(n.ID) {
			return errInput
		}
	}
	if remove {
		l.Nodes = slices.DeleteFunc(l.Nodes, func(n Node) bool { return n.Group == id })
	} else {
		for i, n := range l.Nodes {
			if n.Group == id {
				l.Nodes[i].Group = keep
				l.Nodes[i].Source = ""
			}
		}
	}
	l.Groups = slices.DeleteFunc(l.Groups, func(g Group) bool { return g.ID == id })
	return nil
}

// A separate random key lives in the Mac login keychain. An unreadable file
// or missing key must never cause the app to silently overwrite a library.
const vaultLimit = 32 << 20

var errVault = errors.New("unavailable encrypted library")

type Vault struct {
	path string
	aead cipher.AEAD
}

func OpenVault(dir string, key []byte) (*Vault, Library, error) {
	if len(key) != 32 {
		return nil, Library{}, errVault
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, Library{}, errVault
	}
	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return nil, Library{}, errVault
	}
	v := &Vault{filepath.Join(dir, VaultFile), aead}
	info, e := os.Lstat(v.path)
	if errors.Is(e, os.ErrNotExist) {
		return v, empty(), nil
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() > vaultLimit {
		return nil, Library{}, errVault
	}
	data, e := os.ReadFile(v.path)
	if e != nil || len(data) > vaultLimit {
		return nil, Library{}, errVault
	}
	plain, e := aead.Open(nil, nil, data, []byte(vaultContext))
	if e != nil {
		return nil, Library{}, errVault
	}
	defer clear(plain)
	var lib Library
	if json.Unmarshal(plain, &lib) != nil || !lib.valid() {
		return nil, Library{}, errVault
	}
	return v, lib, nil
}

const VaultFile = "library.mac.v1"
const vaultContext = "org.cakenet.direct/mac-library/v1"

func (v *Vault) save(l Library) error {
	if !l.valid() {
		return errInput
	}
	raw, e := json.Marshal(l)
	if e != nil {
		return errVault
	}
	defer clear(raw)
	if len(raw)+v.aead.Overhead() > vaultLimit {
		return errVault
	}
	data := v.aead.Seal(nil, nil, raw, []byte(vaultContext))
	f, e := os.CreateTemp(filepath.Dir(v.path), ".library-")
	if e != nil {
		return errVault
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil || os.Rename(f.Name(), v.path) != nil {
		return errVault
	}
	return nil
}
func agentOK(s string) bool {
	return len(s) <= 256 && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r > 126 }) < 0
}
func stats(added, skipped, duplicate int) string {
	s := fmt.Sprintf("已新增 %d 个节点", added)
	if skipped > 0 {
		s += fmt.Sprintf("，跳过 %d 条不支持的记录", skipped)
	}
	if duplicate > 0 {
		s += fmt.Sprintf("，忽略 %d 条重复记录", duplicate)
	}
	return s
}
