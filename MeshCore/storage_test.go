package main

import (
	"bytes"
	"errors"
	"os"
	"tailscale.com/ipn"
	"testing"
)

func TestDPAPI(t *testing.T) {
	dir := t.TempDir()
	s, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("a fake, isolated identity and machine key for this test")
	if err = s.WriteState("identity", payload); err != nil {
		t.Fatal(err)
	}
	buf, err := os.ReadFile(s.path)
	if err != nil || bytes.Contains(buf, payload) || bytes.Contains(buf, []byte("identity")) {
		t.Fatal("plaintext state")
	}
	other, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := other.ReadState("identity")
	if err != nil || !bytes.Equal(payload, p) {
		t.Fatal("DPAPI read")
	}
	p[0]++
	again, _ := other.ReadState("identity")
	if !bytes.Equal(again, payload) {
		t.Fatal("mutable session state")
	}
	if err = other.WriteState("identity", nil); err != nil {
		t.Fatal(err)
	}
	if _, err = other.ReadState("identity"); !errors.Is(err, ipn.ErrStateNotExist) {
		t.Fatal("delete identity")
	}
	if err = os.WriteFile(s.path, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = openStore(dir); err == nil {
		t.Fatal("unreadable file replaced")
	}
	if b, _ := os.ReadFile(s.path); string(b) != "incomplete" {
		t.Fatal("overwrote bad file")
	}
}
