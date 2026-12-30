package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalDashboard(t *testing.T) {
	calls := 0
	d := &dashboard{host: "127.0.0.1:49721", process: func(q request) (result, error) { calls++; return result{"ok": true}, nil }}
	networkCalls := 0
	d.network = func([]byte) map[string]any { networkCalls++; return map[string]any{"ok": true} }
	origin := "http://" + d.host
	call := func(path, auth, from, host, ip, body string) (int, result) {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Host = host
		req.RemoteAddr = ip + ":2222"
		req.Header.Set("Authorization", "Bearer "+auth)
		req.Header.Set("Origin", from)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, req)
		var data result
		json.Unmarshal(rec.Body.Bytes(), &data)
		if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatal("unsafe response")
		}
		return rec.Code, data
	}
	local := "127.0.0.1"
	nonce := strings.Split(d.url(), "#")[1]
	if status, _ := call("/session", nonce, "https://other.example", d.host, local, "{}"); status != 403 {
		t.Fatal("cross origin")
	}
	status, res := call("/session", nonce, origin, d.host, local, "{}")
	if status != 200 {
		t.Fatal("bootstrap")
	}
	token := res["token"].(string)
	if token == nonce || len(token) < 32 {
		t.Fatal("session")
	}
	if status, _ := call("/session", nonce, origin, d.host, local, "{}"); status != 403 {
		t.Fatal("bootstrap replay")
	}
	msg := `{"op":"status"}`
	for _, test := range [][5]string{
		{nonce, origin, d.host, local, msg}, {token, origin, "attacker.test", local, msg},
		{token, "null", d.host, local, msg}, {token, "https://other.example", d.host, local, msg},
		{token, origin, d.host, "10.0.1.3", msg}, {"", origin, d.host, local, msg},
		{token, origin, d.host, local, `{"op":"stop"}`}, {token, origin, d.host, local, msg + msg},
		{token, origin, d.host, local, `{"op":"status","extra":true}`}, {token, origin, d.host, local, strings.Repeat("A", 8300)},
	} {
		if s, _ := call("/action", test[0], test[1], test[2], test[3], test[4]); s != 403 {
			t.Fatal("unsafe request")
		}
	}
	for _, test := range [][5]string{{nonce, origin, d.host, local, msg}, {token, "https://evil.example", d.host, local, msg}, {token, origin, d.host, "10.0.0.1", msg}, {token, origin, "localhost", local, msg}, {token, origin, d.host, local, strings.Repeat("a", (8<<20)+1)}} {
		if code, _ := call("/network", test[0], test[1], test[2], test[3], test[4]); code != 403 {
			t.Fatal("unprotected network action")
		}
	}
	if networkCalls != 0 {
		t.Fatal("unauthorized control call")
	}
	if code, _ := call("/network", token, origin, d.host, local, strings.Repeat("a", 12000)); code != 200 || networkCalls != 1 {
		t.Fatal("authenticated node payload failed")
	}
	if calls != 0 {
		t.Fatal("side effects")
	}
	if s, _ := call("/action", token, origin, d.host, local, msg); s != 200 || calls != 1 {
		t.Fatal("valid status failed")
	}
}
