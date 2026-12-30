package main

import (
	"context"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

// These macOS-only checks use an ephemeral socket owned by this test
// process. They do not open a browser, touch Keychain, or query any host.
func TestMacProcessAndSocketIdentity(t *testing.T) {
	pid := strconv.Itoa(os.Getpid())
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.Stat(path)
	got, gotErr := os.Stat(executable(pid))
	if err != nil || gotErr != nil || !os.SameFile(want, got) {
		t.Fatal("kernel process path lookup failed")
	}
	for _, n := range []string{"", "0", "-1", "unknown", "1234567890123"} {
		if executable(n) != "" {
			t.Fatal("invalid PID")
		}
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, e := (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
	server, e := ln.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	src, dst := server.RemoteAddr().String(), server.LocalAddr().String()
	if connectionPID(src, dst) != pid || connectionPID(dst, src) != pid || macSSHClient(server) || browserClient("not-open", server) {
		t.Fatal("unexpected socket owner")
	}
}
func TestMacSignatureRequirement(t *testing.T) {
	if !checkedApp("/usr/bin/ssh") || checkedApp(t.TempDir()) {
		t.Fatal("could not verify the system SSH executable or rejected input was trusted")
	}
}
