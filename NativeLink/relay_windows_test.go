package main

import (
	"bytes"
	"cakenet.local/link/internal/trust"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateRelayAccount(t *testing.T) {
	dir := t.TempDir()
	s := service{dir: dir}
	if s.start() != nil {
		t.Fatal("start")
	}
	defer s.stop()
	id, _ := trust.New(trust.Device)
	const dummy = "sample_account_for_qa"
	if _, e := s.process(request{Op: "relay", Enable: true, Code: dummy}); e == nil {
		t.Fatal("unpaired")
	}
	cfg, e := s.cfg.pair(trust.Card(id.Cert), "192.168.15.23", false)
	if e != nil {
		t.Fatal(e)
	}
	s.cfg = cfg
	q := request{Op: "relay", Enable: true, Code: "zrok2 enable " + dummy, Peer: trust.Fingerprint(id.Cert), Self: trust.Fingerprint(cfg.Identity.Cert)}
	if _, e = s.process(q); e != nil {
		t.Fatal(e)
	}
	saved, e := load(dir)
	if e != nil || saved.Relay != dummy {
		t.Fatal("not saved")
	}
	raw, e := os.ReadFile(filepath.Join(dir, "direct.v1"))
	if e != nil || bytes.Contains(raw, []byte(dummy)) {
		t.Fatal("unprotected")
	}
	v, _ := s.process(request{Op: "status"})
	b, _ := json.Marshal(v)
	if v["relay"] != "standby" || bytes.Contains(b, []byte(dummy)) {
		t.Fatal("unsafe status")
	}
	q.Enable = false
	q.Code = ""
	if _, e = s.process(q); e != nil {
		t.Fatal(e)
	}
	saved, e = load(dir)
	if e != nil || saved.Relay != "" || !saved.match(q) {
		t.Fatal("remove")
	}
}
