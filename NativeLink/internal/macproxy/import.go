package macproxy

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"strings"
)

type snapshot struct {
	Groups  []sourceGroup
	Skipped int
}
type sourceGroup struct {
	Key, Name, URL, Agent, Before, After string
	Disabled                             bool
	Items                                []incoming
}
type row map[string]string

func (r row) get(k string) string { return r[strings.ToLower(k)] }
func decodeRows(raw []byte) ([]row, error) {
	var input []obj
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !json.Valid(raw) || d.Decode(&input) != nil || len(input) > maxRows {
		return nil, errInput
	}
	out := make([]row, len(input))
	for i, entry := range input {
		m := row{}
		for key, val := range entry {
			k := strings.ToLower(key)
			switch v := val.(type) {
			case json.Number:
				m[k] = v.String()
			case string:
				m[k] = v
			case bool:
				m[k] = strconv.FormatBool(v)
			}
		}
		out[i] = m
	}
	return out, nil
}
func parseDB(subs, profiles []byte) (snapshot, error) {
	groups, e := decodeRows(subs)
	if e != nil || len(groups) > 256 {
		return snapshot{}, errInput
	}
	rows, e := decodeRows(profiles)
	if e != nil {
		return snapshot{}, errInput
	}
	s := snapshot{}
	idx := map[string]int{}
	for _, r := range groups {
		key := r.get("Id")
		if _, ok := idx[key]; ok || !clean(key, 240) {
			return snapshot{}, errInput
		}
		u, ua := strings.TrimSpace(r.get("Url")), strings.TrimSpace(r.get("UserAgent"))
		if !validURL(u) {
			u = ""
		}
		if !agentOK(ua) {
			ua = ""
		}
		idx[key] = len(s.Groups)
		s.Groups = append(s.Groups, sourceGroup{Key: key, Name: safeTitle(r.get("Remarks"), "v2rayN 分组 "+strconv.Itoa(len(s.Groups)+1)), URL: u, Agent: ua, Disabled: !truth(r.get("Enabled")), Before: r.get("PrevProfile"), After: r.get("NextProfile")})
	}
	for _, r := range rows {
		item, e := r.node()
		key := r.get("Subid")
		if e != nil || !clean(key, 240) {
			s.Skipped++
			continue
		}
		index, ok := idx[key]
		if !ok {
			index = len(s.Groups)
			idx[key] = index
			s.Groups = append(s.Groups, sourceGroup{Key: key, Name: "本机未分组"})
		}
		s.Groups[index].Items = append(s.Groups[index].Items, item)
	}
	return s, nil
}
func (r row) node() (incoming, error) {
	v := r.get
	proto := map[string]string{"1": "vmess", "3": "shadowsocks", "4": "socks", "5": "vless", "6": "trojan", "10": "http"}[v("ConfigType")]
	if proto == "" || truth(v("AllowInsecure")) {
		return incoming{}, errInput
	}
	for _, k := range []string{"Cert", "CertSha", "EchConfigList", "VerifyPeerCertByName", "Mldsa65Verify", "Ports", "Finalmask"} {
		switch v(k) {
		case "", "{}", "[]":
		default:
			return incoming{}, errInput
		}
	}
	var p, t obj
	if json.Unmarshal([]byte(first(v("ProtoExtra"), "{}")), &p) != nil || json.Unmarshal([]byte(first(v("TransportExtra"), "{}")), &t) != nil {
		return incoming{}, errInput
	}
	if first(field(p, "AlterId"), first(v("AlterId"), "0")) != "0" || first(field(t, "XhttpExtra"), "{}") != "{}" {
		return incoming{}, errInput
	}
	port, _ := strconv.Atoi(v("Port"))
	s := Spec{Protocol: proto, Host: v("Address"), Port: port, Secret: first(v("Password"), v("Id")), User: v("Username"), Network: v("Network"), Security: v("StreamSecurity"), SNI: v("Sni"), HeaderHost: first(field(t, "Host"), v("RequestHost")), Path: first(field(t, "Path"), v("Path")), Flow: first(field(p, "Flow"), v("Flow")), ALPN: v("Alpn"), FP: v("Fingerprint"), PublicKey: v("PublicKey"), ShortID: v("ShortId"), Mode: field(t, "XhttpMode"), Header: first(field(t, "RawHeaderType"), v("HeaderType")), Spider: v("SpiderX"), Authority: field(t, "GrpcAuthority")}
	switch proto {
	case "vmess":
		s.Cipher = first(field(p, "VmessSecurity"), v("Security"))
	case "shadowsocks":
		s.Cipher = first(field(p, "ShadowsocksMethod"), v("Security"))
	case "vless":
		s.Encryption = field(p, "VlessEncryption")
	}
	if s.Network == "grpc" {
		s.Mode = field(t, "GrpcMode")
	}
	item, e := makeItem(v("Remarks"), s)
	if clean(v("IndexId"), 256) {
		item.Source = v("IndexId")
	}
	return item, e
}
func (s snapshot) merge(l *Library) (int, []incoming, error) {
	n := len(l.Nodes)
	var all []incoming
	created := map[string]sourceGroup{}
	for _, group := range s.Groups {
		key := "v2:" + group.Key
		id := ""
		for _, g := range l.Groups {
			if g.Source == key || group.URL != "" && g.URL == group.URL {
				id = g.ID
				break
			}
		}
		if id == "" {
			id = rand.Text()
			l.Groups = append(l.Groups, Group{ID: id, Source: key, Name: group.Name, URL: group.URL, Agent: group.Agent, Disabled: group.Disabled})
			created[id] = group
		}
		src := map[string]int{}
		seen := map[Spec]bool{}
		for i, v := range l.Nodes {
			if v.Group == id {
				if v.Source != "" {
					src[v.Source] = i
				}
				seen[v.Spec] = true
			}
		}
		for _, v := range group.Items {
			all = append(all, v)
			if idx, found := src[v.Source]; found {
				l.Nodes[idx].Spec = v.Spec
				l.Nodes[idx].Name = v.Name
				seen[v.Spec] = true
				continue
			}
			if seen[v.Spec] {
				continue
			}
			seen[v.Spec] = true
			if v.Source != "" {
				src[v.Source] = len(l.Nodes)
			}
			l.Nodes = append(l.Nodes, Node{ID: rand.Text(), Name: v.Name, Spec: v.Spec, Group: id, Source: v.Source})
		}
	}
	for id, group := range created {
		ref := func(s string) string {
			if s == "" {
				return ""
			}
			result := ""
			for _, v := range l.Nodes {
				if v.Group == id || v.Name != s && v.Source != s {
					continue
				}
				if g := l.group(v.Group); g != nil && (g.Next != "" || g.Previous != "") {
					continue
				}
				if source, ok := created[v.Group]; ok && (source.Before != "" || source.After != "") {
					continue
				}
				if result != "" {
					return ""
				}
				result = v.ID
			}
			return result
		}
		g := l.group(id)
		g.Previous = ref(group.Before)
		g.Next = ref(group.After)
	}
	if !l.valid() {
		return 0, nil, errInput
	}
	return len(l.Nodes) - n, all, nil
}
