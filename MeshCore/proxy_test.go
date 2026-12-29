//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Use the release Xray and a loopback node restricted to two ephemeral test
// destinations. No TUN, system routes, Internet proxy or user profile is used.
// Requiring DERP prevents a direct peer connection from hiding proxy failures.
func TestProxyMesh(t *testing.T) {
	runPrivateNetwork(t, true)
}

type meshProxyFixture struct {
	controlPort, relayPort   int
	controlBytes, relayBytes atomic.Int64
	relays                   sync.Map
	relayStarts              atomic.Int64
}

// Emulate a change of outbound path. Only loopback test sessions are affected.
func (f *meshProxyFixture) dropRelays(t *testing.T) int64 {
	t.Helper()
	before := f.relayStarts.Load()
	dropped := 0
	f.relays.Range(func(c, target any) bool {
		c.(net.Conn).Close()
		target.(net.Conn).Close()
		dropped++
		return true
	})
	if dropped < 2 {
		t.Fatal("two active test relays required")
	}
	return before
}

type meterStream struct {
	remote net.Conn
	meter  *atomic.Int64
}

func (m meterStream) Write(data []byte) (int, error) {
	n, err := m.remote.Write(data)
	m.meter.Add(int64(n))
	return n, err
}

// A restricted SOCKS5 test double. It accepts ONLY the local test controller
// and relay. Both the requested address and actual dial target are loopback.
func (f *meshProxyFixture) serve(client net.Conn, control, relay int) {
	defer client.Close()
	until := time.Now().Add(70 * time.Second)
	client.SetDeadline(until)
	var header [10]byte
	if _, err := io.ReadFull(client, header[:3]); err != nil || !bytes.Equal(header[:3], []byte{5, 1, 0}) {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	if _, err := io.ReadFull(client, header[:]); err != nil || !bytes.Equal(header[:8], []byte{5, 1, 0, 1, 127, 0, 0, 1}) {
		return
	}
	port := int(binary.BigEndian.Uint16(header[8:]))
	var meter *atomic.Int64
	switch port {
	case control:
		meter = &f.controlBytes
	case relay:
		meter = &f.relayBytes
	default:
		return
	}
	target, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return
	}
	defer target.Close()
	target.SetDeadline(until)
	if port == relay {
		f.relayStarts.Add(1)
		f.relays.Store(client, target)
		defer f.relays.Delete(client)
	}
	header[1] = 0
	if _, err := client.Write(header[:]); err != nil {
		return
	}
	go func() { defer client.Close(); io.Copy(client, target) }()
	io.Copy(meterStream{target, meter}, client)
}

func runMeshProxy(t *testing.T, control, relay int) *meshProxyFixture {
	t.Helper()
	path, err := filepath.Abs("../work/dependencies/xray/xray.exe")
	if err != nil {
		t.Fatal(err)
	}
	core, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && os.Getenv("CAKENET_TEST_XRAY") != "1" {
		t.Skip("standalone mesh tests: use build.ps1 -Test to include the pinned Xray")
	}
	if err != nil || fmt.Sprintf("%X", sha256.Sum256(core)) != "AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB" {
		t.Fatal("expected the verified release Xray fixture")
	}
	bind := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	node, ca, ra := bind(), bind(), bind()
	port := func(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }
	fixture := &meshProxyFixture{controlPort: port(ca), relayPort: port(ra)}
	go func() {
		for {
			client, err := node.Accept()
			if err != nil {
				return
			}
			go fixture.serve(client, control, relay)
		}
	}()
	type obj = map[string]any
	forward := func(local, remote int) obj {
		return obj{"listen": "127.0.0.1", "port": local, "protocol": "dokodemo-door", "settings": obj{"network": "tcp", "address": "127.0.0.1", "port": remote}}
	}
	config, err := json.Marshal(obj{
		"log":       obj{"loglevel": "warning", "access": "none"},
		"inbounds":  []obj{forward(fixture.controlPort, control), forward(fixture.relayPort, relay)},
		"outbounds": []obj{{"tag": "proxy", "protocol": "socks", "settings": obj{"address": "127.0.0.1", "port": port(node)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 85*time.Second)
	cmd := exec.CommandContext(ctx, path, "run", "-config", "stdin:")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdin = bytes.NewReader(config)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "TEMP=" + cmd.Dir, "TMP=" + cmd.Dir}
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	ca.Close()
	ra.Close()
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() { cmd.Wait(); close(finished) }()
	t.Cleanup(func() { cancel(); <-finished })
	for _, p := range []int{fixture.controlPort, fixture.relayPort} {
		until := time.Now().Add(5 * time.Second)
		for {
			conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p), time.Second)
			if err == nil {
				conn.Close()
				break
			}
			if time.Now().After(until) {
				t.Fatal("loopback fixture did not start")
			}
			select {
			case <-finished:
				t.Fatalf("Xray test fixture failed to start: %.900s", out.String())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	t.Log("verified Xray running with a loopback-only test node and fixed control and DERP targets")
	return fixture
}
