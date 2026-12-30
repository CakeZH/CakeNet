package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

//go:embed panel/*
var files embed.FS

func (d *dashboard) loadAssets() error {
	d.assets = map[string][]byte{}
	for p, name := range map[string]string{"/": "index.html", "/app.css": "app.css", "/app.js": "app.js", "/network.js": "network.js", "/network.css": "network.css", "/cedar.svg": "cedar.svg", "/clay.svg": "clay.svg", "/classic.svg": "classic.svg", "/cake.svg": "cake.svg"} {
		data, err := files.ReadFile("panel/" + name)
		if err != nil {
			return err
		}
		d.assets[p] = data
	}
	return nil
}

type dashboard struct {
	mu           sync.Mutex
	host         string
	nonce, token string
	expiry       time.Time
	assets       map[string][]byte
	process      func(request) (result, error)
	network      func([]byte) map[string]any
	quit         func()
}

func (d *dashboard) url() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nonce = rand.Text() + rand.Text()
	d.expiry = time.Now().Add(80 * time.Second)
	return "http://" + d.host + "/#" + d.nonce
}
func auth(value, key string) bool {
	return key != "" && subtle.ConstantTimeCompare([]byte(value), []byte("Bearer "+key)) == 1
}
func (d *dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	deny := func() { http.Error(w, "Unavailable", 403) }
	ip, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil || ip != "127.0.0.1" || r.Host != d.host || r.URL.IsAbs() || r.RequestURI != r.URL.Path {
		deny()
		return
	}
	if r.Method == "GET" {
		body, ok := d.assets[r.URL.Path]
		if !ok {
			deny()
			return
		}
		typ := map[string]string{"/": "text/html", "/app.js": "text/javascript", "/network.js": "text/javascript", "/network.css": "text/css", "/app.css": "text/css", "/cedar.svg": "image/svg+xml", "/clay.svg": "image/svg+xml", "/classic.svg": "image/svg+xml", "/cake.svg": "image/svg+xml"}[r.URL.Path]
		if typ == "" {
			deny()
			return
		}
		w.Header().Set("Content-Type", typ+"; charset=utf-8")
		w.Write(body)
		return
	}
	limit := int64(8192)
	if r.URL.Path == "/network" && d.network != nil {
		limit = 8 << 20
	}
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+d.host || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Authorization")) != 1 || r.ContentLength < 0 || r.ContentLength > limit {
		deny()
		return
	}
	w.Header().Set("Content-Type", "application/json")
	header := r.Header.Get("Authorization")
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.URL.Path == "/session" && auth(header, d.nonce) && time.Now().Before(d.expiry) {
		d.nonce = ""
		d.token = rand.Text() + rand.Text()
		json.NewEncoder(w).Encode(result{"ok": true, "token": d.token})
		return
	}
	if r.URL.Path == "/network" && d.network != nil && auth(header, d.token) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		defer clear(raw)
		if err != nil || int64(len(raw)) != r.ContentLength {
			deny()
			return
		}
		json.NewEncoder(w).Encode(d.network(raw))
		return
	}
	if r.URL.Path != "/action" || !auth(header, d.token) {
		deny()
		return
	}
	var q request
	dec := json.NewDecoder(io.LimitReader(r.Body, 8193))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || strings.Contains(q.Op, "/") {
		deny()
		return
	}
	switch q.Op {
	case "quit":
		d.token = ""
		json.NewEncoder(w).Encode(result{"ok": true})
		d.quit()
		return
	case "relay", "libraryAccept", "libraryDecline", "card", "status", "inspect", "pair", "forget", "connect", "disconnect", "address", "resolver", "resolve", "webStart", "webOpen", "webClose", "webStop", "orcaStart", "orcaStop", "sshStart", "sshStop", "macStart", "macStop":
	default:
		deny()
		return
	}
	res, e := d.process(q)
	if e != nil {
		res = result{"ok": false}
	}
	json.NewEncoder(w).Encode(res)
}
