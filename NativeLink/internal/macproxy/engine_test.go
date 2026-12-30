package macproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sample(t *testing.T) Spec {
	t.Helper()
	v, e := single("vless://4c784ee2-85b6-4e2c-be03-0a35763b6ae3@edge.example.test:443?type=ws&security=tls&path=%2Fprobe#Test")
	if e != nil {
		t.Fatal(e)
	}
	return v.Spec
}
func TestRealEngineOffline(t *testing.T) {
	file := os.Getenv("CAKENET_QA_CORE")
	if file == "" && runtime.GOOS == "windows" {
		file = filepath.Join("..", "..", "..", "work", "dependencies", "xray", "xray.exe")
	}
	if file == "" {
		t.Skip("set CAKENET_QA_CORE to a verified local Xray")
	}
	path, e := filepath.Abs(file)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(path); e != nil {
		t.Skip("pinned engine unavailable")
	}
	if runtime.GOOS == "windows" && !verified(path, "AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB") {
		t.Fatal("expected pinned Xray executable")
	}
	eng := Engine{path: path}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	s := sample(t)
	p := Policy{Groups: recommended(), Split: []Rule{{"app", "/Applications/Safari.app/", "local", false}, {"domain", "*.example.test", "proxy", false}, {"domain", "test.example", "local", false}, {"ip", "192.0.2.0/24", "deny", false}}}
	for _, selective := range []bool{false, true} {
		p.Selective = selective
		b, e := proxyConfig([]Spec{s, s, s}, netip.MustParseAddr("203.0.113.22"), "en0", p)
		if e != nil {
			t.Fatal(e)
		}
		if v, e := eng.command(ctx, b, true).CombinedOutput(); e != nil {
			t.Fatalf("fixture rejected %v %s", e, v)
		}
	}
	v := []incoming{}
	for _, proto := range []string{"vmess", "vless", "trojan", "socks", "http", "shadowsocks"} {
		for _, netType := range []string{"raw", "ws", "grpc", "httpupgrade", "xhttp"} {
			spec := s
			spec.Protocol = proto
			spec.Network = netType
			if proto == "http" || proto == "socks" {
				spec.User = "test"
			}
			if proto == "shadowsocks" {
				spec.Cipher = "aes-256-gcm"
			}
			item, e := makeItem("sample", spec)
			if e != nil {
				t.Fatal(e)
			}
			v = append(v, item)
		}
	}
	if e := eng.validate(ctx, v); e != nil {
		t.Fatal("offline outbound check", e)
	}
	// The only request accepted below is loopback -> loopback. No requests
	// to actual nodes, public web sites or system proxy changes.
	listen, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listen.Close()
	done := make(chan string, 1)
	go func() {
		conn, e := listen.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		line, _ := bufio.NewReader(conn).ReadString('\n')
		done <- line
		fmt.Fprint(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	}()
	stub := Spec{Protocol: "http", Host: "127.0.0.1", Port: listen.Addr().(*net.TCPAddr).Port, Network: "raw", Header: "none", Security: "none"}
	cs, stop, e := eng.listeners(ctx, [][]Spec{{stub}}, latencyHost, "443")
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	unauth, e := net.DialTimeout("tcp4", cs[0].addr(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	unauth.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(unauth, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", latencyHost, latencyHost)
	reply, _ := http.ReadResponse(bufio.NewReader(unauth), nil)
	if reply != nil {
		reply.Body.Close()
		if reply.StatusCode/100 == 2 {
			t.Fatal("unauthenticated access")
		}
	}
	unauth.Close()
	select {
	case <-done:
		t.Fatal("unauthorized request reached the node")
	default:
	}
	if measure(ctx, cs[0]) > 0 {
		t.Fatal("a rejected CONNECT succeeded")
	}
	select {
	case line := <-done:
		if !strings.HasPrefix(line, "CONNECT "+latencyHost+":443 ") {
			t.Fatal("unexpected request")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("authenticated request was not routed")
	}
}
func TestPolicyConfig(t *testing.T) {
	s := sample(t)
	p := Policy{Selective: true, LocalLink: true, Groups: recommended(), Split: []Rule{{"domain", "*.example.test", "proxy", false}, {"domain", "store.example.test", "local", false}, {"app", "Mail", "deny", false}}}
	for _, v := range [][3]string{
		{"youtube.com", "Safari", "proxy"}, {"m.youtube.com", "Safari", "proxy"}, {"notyoutube.com", "Safari", "local"},
		{"baidu.com", "Orca", "proxy"}, {"baidu.com", "Safari", "local"}, {"mail.google.com", "Mail", "deny"}, {"https://chatgpt.com/auth", "", "proxy"},
		{"login.example.test", "", "proxy"}, {"store.example.test", "", "local"}, {"::1", "", "system"}, {"2606:4700:4700::1111", "", "deny"},
	} {
		got, _, e := p.preview(v[0], v[1])
		if e != nil || got != v[2] {
			t.Fatalf("bad preview %q -> %s %v", v, got, e)
		}
	}
	for _, selective := range []bool{true, false} {
		p.Selective = selective
		cfg, e := proxyConfig([]Spec{s}, netip.MustParseAddr("203.0.113.4"), "en0", p)
		if e != nil {
			t.Fatal(e)
		}
		var r struct {
			Outbounds []struct{ Protocol string }
			Routing   struct {
				Rules []struct {
					OutboundTag string
					Process     []string
				}
			}
		}
		if json.Unmarshal(cfg, &r) != nil || r.Outbounds[0].Protocol != "blackhole" {
			t.Fatal("default is not closed")
		}
		if strings.Contains(string(cfg), `"freedom"`) != selective {
			t.Fatal("direct outbound leaked across modes")
		}
		if strings.Contains(string(cfg), "localhost") || !strings.Contains(string(cfg), dnsURL) {
			t.Fatal("resolver fallback")
		}
		for _, rule := range r.Routing.Rules {
			if rule.OutboundTag == "local" && len(rule.Process) == 0 {
				t.Fatal("unknown process goes direct")
			}
		}
		if r.Routing.Rules[len(r.Routing.Rules)-1].OutboundTag != "proxy" {
			t.Fatal("default route")
		}
	}
}
