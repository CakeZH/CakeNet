package macproxy

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCodecAndValidation(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	values := []string{
		"vless://4c784ee2-85b6-4e2c-be03-0a35763b6ae3@node.example:443?type=ws&security=tls&host=cdn.example&path=%2Fc%3Fd%3D1#test",
		"vless://id@node.example:443?type=grpc&security=reality&pbk=sample&sid=ee&serviceName=my%20service&fp=chrome&authority=cdn.example#test",
		"vmess://" + b64(`{"ps":"虚构 VMess","add":"node.example","port":443,"id":"id","net":"tcp","aid":0,"tls":"tls"}`),
		"trojan://a%40x%3A%2B@edge.test:443?sni=service.test&type=xhttp&path=%2Fstream&mode=auto#test",
		"ss://" + b64("aes-256-gcm:hello:you@edge.test:8388") + "#legacy",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:s@fe:pass")) + "@edge.test:443#test",
		"socks5://person:abc%40x@edge.test:1080#local",
		"socks://example.test:1080#noauth",
		"vless://a@[2001:db8::1]:443?type=httpupgrade&security=tls#test",
	}
	for i, raw := range values {
		n, e := single(raw)
		if e != nil {
			t.Fatalf("case %d: parse", i)
		}
		link, e := n.Spec.link(n.Name)
		if e != nil {
			t.Fatalf("case %d: export", i)
		}
		again, e := single(link)
		if e != nil || again.Spec != n.Spec {
			t.Fatalf("case %d: round trip", i)
		}
		if _, e = json.Marshal(n.Spec.outbound("test")); e != nil {
			t.Fatal(e)
		}
	}
	batch := strings.Join(values, "\n") + "\n" + values[0] + "\nnot a link\n"
	for _, input := range []string{batch, b64(batch)} {
		p, e := parseLinks(input)
		if e != nil || len(p.Items) != len(values) || p.Duplicates != 1 || p.Rejected != 1 {
			t.Fatal("batch validation")
		}
	}
	for _, bad := range []string{
		"https://provider.test/sub", "http://id:secret@server.test:8080", "file:///tmp/x", "vmess://garbage", "socks://x.test:0", "trojan://s@x.test:443?allowInsecure=1", "trojan://s@x.test:443?AllowInsecure=true", "ss://user:pass@x.test:443?plugin=test",
		"vless://s@x.test:443?extra=bad", "vless://s@x.test:443?type=unknown", "vless://s@x.test:443?security=reality", "vless://s@x.test:443?sni=a%0Aextra", "socks://user@x.test:99999", `{"inbounds":[{"listen":"0.0.0.0"}]}`,
		"vmess://" + b64(`{"add":"node.example","port":443,"id":"x","aid":1}`),
	} {
		if _, e := parseLinks(bad); e == nil {
			t.Fatal("accepted unsupported input")
		}
	}
	if _, e := parseLinks(strings.Repeat("x", maxImport+1)); e == nil {
		t.Fatal("input limit")
	}
	if _, e := parseLinks(strings.Repeat(values[0]+"\n", maxRows+1)); e == nil {
		t.Fatal("line limit")
	}
}
func TestVaultConfidentialityAndTamper(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	v, l, e := OpenVault(dir, key)
	if e != nil {
		t.Fatal(e)
	}
	s := sample(t)
	l.Groups = []Group{{ID: rand.Text(), URL: "https://sub.example.test/api?token=dummy-token", Name: "Fixture group"}}
	l.add(parsed{Items: []incoming{{Name: "Favorite", Spec: s}}}, l.Groups[0].ID)
	l.Selected = l.Nodes[0].ID
	if e = v.save(l); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, VaultFile)
	data, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	for _, value := range []string{s.Host, s.Secret, l.Groups[0].Name, "dummy-token"} {
		if bytes.Contains(data, []byte(value)) {
			t.Fatal("plaintext in vault")
		}
	}
	if _, out, e := OpenVault(dir, key); e != nil || !slices.Equal(l.Nodes, out.Nodes) || l.Selected != out.Selected {
		t.Fatal("reload")
	}
	if _, _, e := OpenVault(dir, make([]byte, 32)); e == nil {
		t.Fatal("accepted wrong key")
	}
	if e = v.save(l); e != nil {
		t.Fatal(e)
	}
	next, _ := os.ReadFile(file)
	if bytes.Equal(data, next) {
		t.Fatal("same encrypted content")
	}
	next[12] ^= 0x40
	if os.WriteFile(file, next, 0600) != nil {
		t.Fatal("tamper fixture")
	}
	if _, _, e := OpenVault(dir, key); e == nil {
		t.Fatal("accepted damaged vault")
	}
	now, _ := os.ReadFile(file)
	if !bytes.Equal(now, next) {
		t.Fatal("overwrote unreadable vault")
	}
}
func TestDatabaseInteropAndChains(t *testing.T) {
	groups := `[{"Id":1100000000000000001,"Remarks":"代理入口","Enabled":1},{"Id":"g2","Remarks":"常规","Url":"https://subs.test/list","PrevProfile":"edge","Enabled":1}]`
	rows := `[{"IndexId":"edge","Subid":1100000000000000001,"ConfigType":4,"Address":"in.test","Port":8888,"Username":"demo","Password":"example","Remarks":"入口"},{"IndexId":"main","Subid":"g2","ConfigType":5,"Address":"server.test","Port":443,"Id":"id","Network":"ws","TransportExtra":"{\"Path\":\"/data\"}","StreamSecurity":"tls","Remarks":"主节点"},{"Subid":"g2","ConfigType":6,"AllowInsecure":true},{"Subid":"g2","ConfigType":99}]`
	snap, e := parseDB([]byte(groups), []byte(rows))
	if e != nil || snap.Skipped != 2 {
		t.Fatal("db read", e)
	}
	l := empty()
	count, _, e := snap.merge(&l)
	if e != nil || count != 2 || len(l.Groups) != 2 || l.Groups[1].Previous != l.Nodes[0].ID {
		t.Fatal("db merge")
	}
	n := &l.Nodes[1]
	n.Favorite = true
	n.Alias = "本地"
	l.Selected = n.ID
	if n.Spec.Path != "/data" || len(l.path(*n)) != 2 {
		t.Fatal("transport or chain lost")
	}
	count, _, e = snap.merge(&l)
	if e != nil || count != 0 || l.Nodes[1].Alias != "本地" || !l.Nodes[1].Favorite {
		t.Fatal("reimport lost local preferences")
	}
	if l.dropGroup(l.Groups[0].ID, true) == nil {
		t.Fatal("deleted referenced group")
	}
	p, _ := parseLinks("socks://new.test:8888#other")
	kept := l.refresh(l.Groups[1].ID, p, Usage{})
	if kept != 1 || len(l.Groups) != 3 || !l.valid() || l.node(l.Selected) == nil || len(l.path(*l.node(l.Selected))) != 2 {
		t.Fatal("lost selected path")
	}
	duplicate := l.clone()
	duplicate.Groups[0].Previous = l.Selected
	if duplicate.valid() {
		t.Fatal("accepted cyclic references")
	}
}
func TestCustomPolicyAndEdits(t *testing.T) {
	n := sample(t)
	if _, e := n.edit(Spec{Host: "new.example", Port: 443}, false); e == nil {
		t.Fatal("moved credentials to new server")
	}
	if _, e := n.edit(Spec{Host: n.Host, Port: 443, SNI: "new.example"}, false); e == nil {
		t.Fatal("reused secret after SNI change")
	}
	if _, e := n.edit(Spec{Host: "new.example", Port: 443, Secret: "fresh"}, false); e != nil {
		t.Fatal(e)
	}
	for _, ip := range []string{"127.0.0.1", "192.168.0.1", "100.64.0.44", "0.0.0.0", "198.19.3.1", "::1", "224.0.0.1", "::ffff:127.0.0.1"} {
		if public(netip.MustParseAddr(ip)) {
			t.Fatal("private first hop")
		}
	}
	for _, bad := range []string{"*", "../test", "/", "/Applications/../Orca.app", "xray/", "self/"} {
		if _, e := normalizeRule(Rule{"app", bad, "local", false}); e == nil {
			t.Fatal("unsafe app name", bad)
		}
	}
	if len(packs) != 10 || len(recommended()) != 4 {
		t.Fatal("missing packs")
	}
	count := 0
	for _, p := range packs {
		count += len(p.Domains)
	}
	if count < 550 {
		t.Fatal("site lists missing")
	}
	p := Policy{Selective: true, Groups: recommended(), Split: []Rule{{"app", "/Applications/Orca.app/", "local", false}, {"domain", "*.youtube.com", "deny", false}, {"ip", "192.0.2.0/24", "proxy", false}, {"ip", "192.0.2.1/32", "local", false}}}
	if !p.valid() {
		t.Fatal(errInput)
	}
	for _, r := range [][3]string{{"m.youtube.com", "/Applications/Orca.app/Contents/MacOS/Orca", "deny"}, {"openai.com", "/Applications/Orca.app/Contents/MacOS/Orca", "local"}, {"google.com", "Other", "proxy"}, {"192.0.2.1", "", "local"}, {"192.0.2.2", "", "proxy"}} {
		if x, _, _ := p.preview(r[0], r[1]); x != r[2] {
			t.Fatal(fmt.Sprintf("preview %s: %s", r[0], x))
		}
	}
}
