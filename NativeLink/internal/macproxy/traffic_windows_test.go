package macproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the generated Mac routing and DNS policy against the very same
// Xray release. No TUN is created. Both exits terminate at a loopback
// recorder, including the DoH destination. The only platform adaptation
// is the drive prefix in the known-process check.
func TestGeneratedPolicyWithLocalXray(t *testing.T) {
	path, e := filepath.Abs(filepath.Join("..", "..", "..", "work", "dependencies", "xray", "xray.exe"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(path); e != nil {
		t.Skip("pinned Xray unavailable")
	}
	if !verified(path, "AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB") {
		t.Fatal("unexpected Xray binary")
	}
	core := Engine{path: path}
	for _, test := range []struct {
		name, host, expect string
		selective          bool
	}{
		{"strict", "sample.test", "proxy", false},
		{"site", "www.youtube.com", "proxy", true},
		{"ordinary", "sample.test", "local", true},
		{"blocked", "private.test", "", true},
		{"gateway DNS", "", "proxy", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			observed := make(chan string, 8)
			sinks := map[string]int{}
			for _, tag := range []string{"local", "proxy"} {
				ln, e := net.Listen("tcp4", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				defer ln.Close()
				sinks[tag] = ln.Addr().(*net.TCPAddr).Port
				go func() {
					c, e := ln.Accept()
					if e != nil {
						return
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(4 * time.Second))
					line, _ := bufio.NewReader(c).ReadString('\n')
					observed <- tag + " " + line
				}()
			}
			ob := Spec{Protocol: "http", Host: "203.0.113.9", Port: 443, Network: "raw", Security: "none", Header: "none"}
			b, e := proxyConfig([]Spec{ob}, netip.MustParseAddr(ob.Host), "en0", Policy{Selective: test.selective, Groups: recommended(), Split: []Rule{{"domain", "private.test", "deny", false}}})
			if e != nil {
				t.Fatal(e)
			}
			var root obj
			if json.Unmarshal(b, &root) != nil {
				t.Fatal("config")
			}
			for i, v := range root["outbounds"].([]any) {
				tag := v.(obj)["tag"].(string)
				if tag == "deny" || tag == "dns-out" {
					continue
				}
				if sinks[tag] == 0 {
					t.Fatal("unexpected external route")
				}
				root["outbounds"].([]any)[i] = obj{"tag": tag, "protocol": "http", "settings": obj{"address": "127.0.0.1", "port": sinks[tag]}}
			}
			for _, v := range root["routing"].(obj)["rules"].([]any) {
				r := v.(obj)
				if procs, ok := r["process"].([]any); ok && len(procs) == 1 && procs[0] == "/" {
					r["process"] = []string{filepath.VolumeName(os.Args[0]) + "/"}
				}
			}
			h := root["inbounds"].([]any)[0].(obj)
			ports, e := reserve(1)
			if e != nil {
				t.Fatal(e)
			}
			h["listen"] = "127.0.0.1"
			h["port"] = ports[0].Port
			h["protocol"] = "dokodemo-door"
			dst, port := "203.0.113.44", 8443
			if test.host == "" {
				dst = dnsServer
				port = 53
			}
			h["settings"] = obj{"address": dst, "port": port, "network": "tcp"}
			data, e := json.Marshal(root)
			if e != nil {
				t.Fatal(e)
			}
			data = []byte(strings.ReplaceAll(string(data), dnsURL, "https://127.0.0.2/dns-query"))
			proc, e := core.start(ctx, data, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer proc.close()
			var c net.Conn
			for i := 0; i < 60 && proc.live(); i++ {
				c, e = net.DialTimeout("tcp4", ports[0].addr(), 100*time.Millisecond)
				if e == nil {
					break
				}
				time.Sleep(30 * time.Millisecond)
			}
			if c == nil {
				t.Fatal("local Xray unavailable")
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			if test.host != "" {
				fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", test.host)
			} else {
				q := []byte{0, 29, 0, 4, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
				c.Write(q)
			}
			if test.expect == "" {
				n, e := c.Read(make([]byte, 1))
				if n != 0 || e == nil || os.IsTimeout(e) {
					t.Fatal("blocked stream was not closed")
				}
				select {
				case <-observed:
					t.Fatal("blocked stream reached an exit")
				case <-time.After(80 * time.Millisecond):
				}
				return
			}
			select {
			case line := <-observed:
				if !strings.HasPrefix(line, test.expect+" CONNECT ") {
					t.Fatal("wrong egress", line)
				}
				if test.host == "" && !strings.Contains(line, "127.0.0.2:443") {
					t.Fatal("not the proxied resolver", line)
				}
			case <-ctx.Done():
				t.Fatal("nothing routed")
			}
		})
	}
}
