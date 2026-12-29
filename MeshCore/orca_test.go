package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/sys/windows"
	"tailscale.com/tstest/integration/testcontrol"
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

// Optional read-only check against an already running desktop. No socket
// is opened by this check and no user data, path or identifier is printed.
func TestInstalledOrcaSocket(t *testing.T) {
	raw := os.Getenv("CAKENET_TEST_ORCA_BIRTH")
	if raw == "" {
		t.Skip("requires an explicitly selected running desktop")
	}
	birth, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		t.Fatal("invalid fixture time")
	}
	rows, err := tcpRows()
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := ownerTable(rows).listener(orcaPort)
	app, err := pinOrca(pid, birth)
	if err != nil {
		t.Fatal("could not pin the current desktop")
	}
	defer app.close()
	if yes, _ := app.listener(); !yes {
		t.Fatal("listener does not match the live process")
	}
	if wrong, e := pinOrca(pid, birth+1); e == nil {
		wrong.close()
		t.Fatal("accepted stale PID")
	}
}

type fixtureApp struct {
	enabled atomic.Bool
	stopped atomic.Bool
	blocked atomic.Bool
	dials   atomic.Int32
}

func (f *fixtureApp) alive() bool            { return !f.stopped.Load() }
func (f *fixtureApp) isClient(net.Conn) bool { return !f.blocked.Load() }
func (f *fixtureApp) listener() (bool, bool) { return f.alive(), f.enabled.Load() }
func (f *fixtureApp) close()                 { f.stopped.Store(true) }
func (f *fixtureApp) dial(ctx context.Context) (net.Conn, error) {
	if !f.enabled.Load() {
		return nil, errOrca
	}
	one, two := net.Pipe()
	f.dials.Add(1)
	go echoOrca(two)
	return one, nil
}

// One synthetic connection for a genuine HTTP upgrade and RFC 6455
// server. The fixture never opens an OS port for a remote peer.
type fixtureSocket struct {
	net.Conn
	used bool
}

func (s *fixtureSocket) Accept() (net.Conn, error) {
	if s.used {
		return nil, net.ErrClosed
	}
	s.used = true
	return s.Conn, nil
}
func (s *fixtureSocket) Close() error   { return nil }
func (s *fixtureSocket) Addr() net.Addr { return s.LocalAddr() }
func echoOrca(c net.Conn) {
	mock := &http.Server{ReadHeaderTimeout: 3 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		stream, err := websocket.Accept(w, req, nil)
		if err != nil {
			return
		}
		defer stream.CloseNow()
		stream.SetReadLimit(2 << 20)
		ctx, done := context.WithTimeout(req.Context(), 22*time.Second)
		defer done()
		for {
			kind, payload, err := stream.Read(ctx)
			if err != nil || stream.Write(ctx, kind, payload) != nil {
				return
			}
		}
	})}
	_ = mock.Serve(&fixtureSocket{Conn: c})
}
func clientHandshake(c net.Conn, host string) error {
	c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := fmt.Fprintf(c, upgradeSample, host); err != nil {
		return err
	}
	v := make([]byte, len(responseSample))
	if _, err := io.ReadFull(c, v); err != nil {
		return err
	}
	if string(v) != responseSample {
		return errOrca
	}
	return nil
}
func roundTrip(t *testing.T, c net.Conn, host string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	only := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return c, nil }}
	stream, _, err := websocket.Dial(ctx, "ws://"+host+"/", &websocket.DialOptions{HTTPClient: &http.Client{Transport: only}})
	if err != nil {
		t.Fatal("desktop WebSocket upgrade:", err)
	}
	t.Cleanup(func() { stream.CloseNow() })
	stream.SetReadLimit(2 << 20)
	for _, payload := range [][]byte{[]byte("mock project"), bytes.Repeat([]byte{0, 16, 0xf2, 0x04, 0xff, 0xaa, 0x10}, 65536)} {
		if err = stream.Write(ctx, websocket.MessageBinary, payload); err != nil {
			t.Fatal(err)
		}
		kind, got, e := stream.Read(ctx)
		if e != nil || kind != websocket.MessageBinary || !bytes.Equal(payload, got) {
			t.Fatal("WebSocket payload mismatch", e)
		}
	}
	return stream
}
func assertOrcaClosed(t *testing.T, stream *websocket.Conn) {
	t.Helper()
	ctx, done := context.WithTimeout(t.Context(), 3*time.Second)
	defer done()
	if _, _, err := stream.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("channel not promptly disconnected")
	}
}
func testOrcaChannels(t *testing.T, control *testcontrol.Server, a, b, third *service, q request, via *meshProxyFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 32*time.Second)
	defer cancel()
	st, err := b.client.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	self := privateIP(st.Self)
	target := netip.MustParseAddr(q.Address)
	if self != target {
		t.Fatal("fixture identity")
	}
	if _, _, err = verifiedMac(ctx, a.client, q); err == nil {
		t.Fatal("windows treated as Mac")
	}
	node := control.Node(st.Self.PublicKey).Clone()
	info := node.Hostinfo.AsStruct()
	info.OS = "macOS"
	node.Hostinfo = info.View()
	control.UpdateNode(node)
	var local netip.Addr
	for {
		local, _, err = verifiedMac(ctx, a.client, q)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("failed to project test Mac")
		}
		time.Sleep(25 * time.Millisecond)
	}
	invalid := q
	invalid.Owner++
	if _, _, err := verifiedMac(ctx, a.client, invalid); err == nil {
		t.Fatal("wrong owner")
	}
	invalid = q
	invalid.Peer = "incorrect"
	if _, _, err := verifiedMac(ctx, a.client, invalid); err == nil {
		t.Fatal("wrong Mac")
	}
	server, err := b.server.Listen("tcp4", ":6768")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			conn, e := server.Accept()
			if e != nil {
				return
			}
			go echoOrca(conn)
		}
	}()
	listen := func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }
	dst := netip.AddrPortFrom(local, orcaPort)
	fromMac := func() (net.Conn, error) {
		short, done := context.WithTimeout(ctx, 2*time.Second)
		defer done()
		return b.server.Sys().Dialer.Get().NetstackDialTCP(short, dst)
	}
	fromPC := func() net.Conn {
		t.Helper()
		c, e := net.DialTimeout("tcp4", a.orca.outgoing.Addr().String(), time.Second)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	q.Enable = false
	busy := &fixtureApp{}
	occupied := func() (net.Listener, error) { return nil, net.ErrClosed }
	if e := a.startOrca(ctx, q, busy, occupied); e != errLocalBusy || !busy.stopped.Load() || a.orca != nil {
		t.Fatal("occupied port did not release the pinned app")
	}
	host := &fixtureApp{}
	if err = a.startOrca(ctx, q, host, listen); err != nil {
		t.Fatal(err)
	}
	defer a.stopOrca()
	if a.orca.incoming != nil {
		t.Fatal("unexpected receiver")
	}
	host.blocked.Store(true)
	denied := fromPC()
	if clientHandshake(denied, orcaLocal) == nil {
		t.Fatal("untrusted process forwarded")
	}
	denied.Close()
	host.blocked.Store(false)
	user := fromPC()
	single := roundTrip(t, user, orcaLocal)
	if c, e := fromMac(); e == nil {
		c.Close()
		t.Fatal("reverse open without permission")
	}
	a.stopOrca()
	if !host.stopped.Load() {
		t.Fatal("process handle was not released")
	}
	assertOrcaClosed(t, single)
	user.Close()
	t.Log("Orca single direction passed, client isolation and reverse denial passed")
	q.Enable = true
	host = &fixtureApp{}
	if err = a.startOrca(ctx, q, host, listen); err != nil {
		t.Fatal(err)
	}
	denied, err = fromMac()
	if err != nil {
		t.Fatal("Mac private listener:", err)
	}
	if clientHandshake(denied, dst.String()) == nil || host.dials.Load() != 0 {
		t.Fatal("routed to local-only Orca")
	}
	denied.Close()
	host.enabled.Store(true)
	// A distinct device legitimately signed into the same private account
	// must never be routed to Windows on the selected Mac's consent.
	other, e := third.client.Status(ctx)
	if e != nil || int64(other.Self.UserID) != q.Owner || privateIP(other.Self) == self {
		t.Fatal("third fixture shares identity")
	}
	short, stop := context.WithTimeout(ctx, 3*time.Second)
	unselected, e := third.server.Sys().Dialer.Get().NetstackDialTCP(short, dst)
	stop()
	if e != nil {
		t.Fatal("third fixture cannot reach isolated listener", e)
	}
	if clientHandshake(unselected, dst.String()) == nil || host.dials.Load() != 0 {
		t.Fatal("unselected personal device was routed")
	}
	unselected.Close()
	t.Log("rejected unselected third device on the same account before reaching the mock app")
	inbound, err := fromMac()
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()
	inWS := roundTrip(t, inbound, dst.String())
	outgoing := fromPC()
	defer outgoing.Close()
	outWS := roundTrip(t, outgoing, orcaLocal)
	sshLive := openFixtureSSH(t, ctx, a, b, third, q)
	defer a.stopSSH()
	checkFixtureSSH(t, sshLive)
	sshBefore := a.ssh
	beforeRefresh := a.orca
	var oldRelays int64
	if via != nil {
		oldRelays = via.dropRelays(t)
	}
	if response, err := a.process(request{Op: "routeRefresh"}, nil, io.Discard); err != nil || response["ok"] != true || a.orca != beforeRefresh {
		t.Fatal("route refresh did not preserve live listeners")
	}
	for _, stream := range []*websocket.Conn{inWS, outWS} {
		probe := []byte("still here after route refresh")
		var before int64
		if via != nil {
			probe = bytes.Repeat(probe, 300)
			before = via.relayBytes.Load()
		}
		if e := stream.Write(ctx, websocket.MessageBinary, probe); e != nil {
			t.Fatal(e)
		}
		_, reply, e := stream.Read(ctx)
		if e != nil || !bytes.Equal(probe, reply) {
			t.Fatal("refresh interrupted Orca WebSockets", e)
		}
		if via != nil && via.relayBytes.Load() < before+int64(len(probe)) {
			t.Fatal("expected the Orca payload to pass through Xray and the test node")
		}
	}
	if via != nil {
		if via.relayStarts.Load() < oldRelays+2 {
			t.Fatal("displaced relay sessions did not reconnect through Xray")
		}
		t.Log("displaced relay sessions reconnected via Xray while both Orca streams remained active")
	}
	if a.ssh != sshBefore {
		t.Fatal("SSH listener replaced during proxy refresh")
	}
	checkFixtureSSH(t, sshLive)
	if a.ssh.status()["connections"] != int32(1) {
		t.Fatal("SSH stream count")
	}
	a.stopSSH()
	closedFixtureSSH(t, sshLive)
	t.Log("SSH survived the transport change and manual stop revoked the stream without stopping Orca")
	t.Log("live Orca channels retained identity and traffic after the transport rebind")
	view := a.orca.status()
	if view["inbound"] != int32(1) || view["outbound"] != int32(1) || host.dials.Load() != 1 {
		t.Fatal("missing active streams")
	}
	t.Log("explicit bidirectional Orca WebSocket upgrades and binary payloads passed via isolated tsnet")
	addr := a.orca.outgoing.Addr().String()
	a.stopOrca()
	assertOrcaClosed(t, inWS)
	assertOrcaClosed(t, outWS)
	if c, e := net.DialTimeout("tcp4", addr, 200*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("listener was not released")
	}
	t.Log("Orca stop closed both directions and freed the loopback listener")
	host = &fixtureApp{}
	host.enabled.Store(true)
	if err = a.startOrca(ctx, q, host, listen); err != nil {
		t.Fatal(err)
	}
	disabled := a.orca
	revokeConn, e := fromMac()
	if e != nil {
		t.Fatal(e)
	}
	revoked := roundTrip(t, revokeConn, dst.String())
	host.enabled.Store(false)
	select {
	case <-disabled.stopped:
	case <-time.After(6 * time.Second):
		t.Fatal("share revocation was not enforced")
	}
	if disabled.status()["issue"] != "disabled" {
		t.Fatal("incorrect revocation reason")
	}
	assertOrcaClosed(t, revoked)
	a.stopOrca()
	t.Log("turning off host network sharing disconnected an active remote client")
	host = &fixtureApp{}
	if err = a.startOrca(ctx, q, host, listen); err != nil {
		t.Fatal(err)
	}
	link := a.orca
	protected := roundTrip(t, fromPC(), orcaLocal)
	sshLive = openFixtureSSH(t, ctx, a, b, third, q)
	checkFixtureSSH(t, sshLive)
	info.OS = "linux"
	node = node.Clone()
	node.Hostinfo = info.View()
	control.UpdateNode(node)
	select {
	case <-link.stopped:
	case <-time.After(6 * time.Second):
		t.Fatal("peer identity guard did not stop the session")
	}
	if link.status()["issue"] != "offline" || !host.stopped.Load() {
		t.Fatal("incorrect shutdown state")
	}
	select {
	case <-a.ssh.closed:
	case <-time.After(6 * time.Second):
		t.Fatal("changed Mac identity retained SSH")
	}
	closedFixtureSSH(t, sshLive)
	if a.ssh.status()["issue"] != "offline" {
		t.Fatal("unexpected SSH stop reason")
	}
	t.Log("device identity change revoked a live SSH session")
	assertOrcaClosed(t, protected)
	t.Log("changed peer identity automatically closed an active WebSocket")
}
