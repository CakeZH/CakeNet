package main

import (
	"bufio"
	"bytes"
	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/trust"
	"context"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

const upgradeSample = "GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
const responseSample = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"

func TestOrcaEnvelope(t *testing.T) {
	request := fmt.Sprintf(upgradeSample, orcaLocal)
	accept, err := checkClient([]byte(request), orcaLocal)
	if err != nil || checkServer([]byte(responseSample), accept) != nil {
		t.Fatal("valid desktop upgrade rejected")
	}
	for _, change := range [][2]string{
		{"GET /", "POST /"}, {"GET /", "GET /unrelated"}, {"GET /", "GET /?test"}, {"GET /", "GET http://example.invalid/"},
		{"Host:", "Origin: https://example.invalid\r\nHost:"}, {"Host:", "Cookie: x\r\nHost:"},
		{"Host:", "Proxy-Authorization: test\r\nHost:"}, {"Host:", "Upgrade: websocket\r\nHost:"},
		{"Host:", "Content-Length: 10\r\nHost:"}, {"Host:", "X-Forwarded-Host: test\r\nHost:"},
		{"Upgrade: websocket", "Upgrade: h2c"}, {"127.0.0.1", "localhost"}, {"17668", "6768"},
		{"dGhlIHNhbXBsZSBub25jZQ==", "invalid"}, {"Version: 13", "Version: 12"},
	} {
		if _, err := checkClient([]byte(strings.Replace(request, change[0], change[1], 1)), orcaLocal); err == nil {
			t.Errorf("accepted %q", change)
		}
	}
	if checkServer([]byte(responseSample), "unrelated") == nil {
		t.Fatal("accepted unrelated server handshake")
	}
	if checkServer([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), accept) == nil {
		t.Fatal("accepted non-websocket response")
	}
	for _, raw := range []string{"GET /\n\n", "GET / HTTP/1.1\r\nX:\x00test\r\n\r\n", strings.Repeat("x", upgradeLimit) + "\r\n\r\n"} {
		if _, err := upgradeHeader(bufio.NewReaderSize(strings.NewReader(raw), upgradeLimit)); err == nil {
			t.Fatal("unsafe header accepted")
		}
	}
}
func TestOrcaOwner(t *testing.T) {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pid := windows.GetCurrentProcessId()
	rows, err := tcpRows()
	if err != nil {
		t.Fatal(err)
	}
	table := ownerTable(rows)
	src, dst := loopPort(client.LocalAddr()), loopPort(l.Addr())
	owner, wide := table.listener(dst)
	if owner != pid || wide || table.connection(src, dst) != pid || table.connection(dst, src) != pid || table.connection(src, 0) != 0 {
		t.Fatal("owner mismatch")
	}
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &created, &exit, &kernel, &user) != nil {
		t.Fatal("process time")
	}
	birth := int64(created.HighDateTime)<<32 | int64(created.LowDateTime)
	if _, err = pinOrca(pid, birth); err == nil {
		t.Fatal("trusted non-Orca executable")
	}
	if _, err = pinOrca(pid, birth+1); err == nil {
		t.Fatal("trusted stale PID")
	}
}

type syntheticOrca struct{ allowed bool }

func (f *syntheticOrca) close()                 {}
func (f *syntheticOrca) alive() bool            { return true }
func (f *syntheticOrca) listener() (bool, bool) { return true, true }
func (f *syntheticOrca) isClient(net.Conn) bool { return f.allowed }
func (f *syntheticOrca) dial(context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer a.Close()
		a.SetDeadline(time.Now().Add(8 * time.Second))
		header, e := upgradeHeader(bufio.NewReader(a))
		if e != nil || string(header) != fmt.Sprintf(upgradeSample, orcaLocal) {
			return
		}
		if _, e = io.WriteString(a, responseSample); e != nil {
			return
		}
		io.Copy(a, a)
	}()
	return b, nil
}
func TestOrcaSimultaneousSessions(t *testing.T) {
	a, e := trust.New(trust.Device)
	if e != nil {
		t.Fatal(e)
	}
	b, e := trust.New(trust.Device)
	if e != nil {
		t.Fatal(e)
	}
	x, e := link.New(a, b.Cert, false)
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	y, e := link.New(b, a.Cert, true)
	if e != nil {
		t.Fatal(e)
	}
	defer y.Close()
	open := func(n *link.Node) *orcaChannel {
		r := &orcaChannel{lease: newLease(time.Minute), app: &syntheticOrca{true}}
		t.Cleanup(r.close)
		id, e := n.Publish("orca", "", time.Minute, func(ctx context.Context, c net.Conn) { r.handle(ctx, n, c, true) })
		if e != nil {
			t.Fatal(e)
		}
		r.id = id
		return r
	}
	p, q := open(x), open(y)
	ssh, e := x.Publish("ssh", "", time.Minute, func(_ context.Context, c net.Conn) { io.Copy(c, c) })
	if e != nil {
		t.Fatal(e)
	}
	l := fixtureListener(t)
	c, e := net.Dial("tcp4", l.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	d, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	go x.Attach(t.Context(), c, "direct")
	go y.Attach(t.Context(), d, "direct")
	until := time.Now().Add(6 * time.Second)
	for !x.Present("direct") || !y.Present("direct") {
		if time.Now().After(until) {
			t.Fatal("peer missing")
		}
		time.Sleep(10 * time.Millisecond)
	}
	pair := func(n *link.Node, r *orcaChannel) net.Conn {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close() })
		go r.handle(r.ctx, n, b, false)
		a.SetDeadline(time.Now().Add(5 * time.Second))
		if _, e := fmt.Fprintf(a, upgradeSample, orcaLocal); e != nil {
			t.Fatal(e)
		}
		reply, e := upgradeHeader(bufio.NewReader(a))
		if e != nil || string(reply) != responseSample {
			t.Fatal("upgrade", e)
		}
		return a
	}
	check := func(c net.Conn) {
		t.Helper()
		payload := bytes.Repeat([]byte("synthetic Orca frame"), 250)
		if _, e := c.Write(payload); e != nil {
			t.Fatal(e)
		}
		received := make([]byte, len(payload))
		if _, e := io.ReadFull(c, received); e != nil || !bytes.Equal(received, payload) {
			t.Fatal("interrupted Orca", e)
		}
	}
	pc, mac := pair(x, p), pair(y, q)
	check(pc)
	check(mac)
	if p.inbound.Load() != 1 || p.outbound.Load() != 1 || q.inbound.Load() != 1 || q.outbound.Load() != 1 {
		t.Fatal("missing active channels")
	}
	service, _ := y.Find("ssh")
	s, e := y.Open(t.Context(), service)
	if e != nil {
		t.Fatal(e)
	}
	s.SetDeadline(time.Now().Add(3 * time.Second))
	check(s)
	x.Revoke(ssh)
	if _, e = s.Read(make([]byte, 1)); e != io.EOF {
		t.Fatal("SSH revoke", e)
	}
	s.Close()
	check(mac)
	check(pc)
	y.Revoke(q.id)
	if _, e = pc.Read(make([]byte, 1)); e != io.EOF {
		t.Fatal("Orca not revoked", e)
	}
	check(mac)
	if !y.Present("direct") || !x.Present("direct") {
		t.Fatal("independent direct link interrupted")
	}
	rejected := &orcaChannel{lease: newLease(time.Minute), app: &syntheticOrca{false}}
	defer rejected.close()
	guest, endpoint := net.Pipe()
	defer guest.Close()
	go rejected.handle(rejected.ctx, y, endpoint, false)
	guest.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e = guest.Read(make([]byte, 1)); e != io.EOF {
		t.Fatal("non-Orca source admitted", e)
	}
}
