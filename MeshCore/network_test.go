package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cakenet.local/meshcore/dropgate"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// This control plane, DERP relay, STUN server and both peers live on the test
// machine. No login, production control server or real tailnet participates.
func TestPrivateNetwork(t *testing.T) { runPrivateNetwork(t, false) }

func runPrivateNetwork(t *testing.T, throughProxy bool) {
	t.Helper()
	netns.SetEnabled(false)
	defer netns.SetEnabled(true)
	for _, key := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TSNET_FORCE_LOGIN"} {
		t.Setenv(key, "")
	}
	ctx, done := context.WithTimeout(context.Background(), 50*time.Second)
	defer done()
	control := &testcontrol.Server{AllNodesSameUser: true, AllOnline: true, RequireAuth: true, DERPMap: integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"), Logf: logger.Discard}
	if throughProxy {
		// Exercise normal socket rebinding while simulating a TCP-only node.
		control.DefaultNodeCapabilities = &tailcfg.NodeCapMap{nodecap.OnlyTCP443: {}, nodecap.FileSharing: {}}
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	defer control.HTTPTestServer.Close()
	if !strings.HasPrefix(control.HTTPTestServer.URL, "http://127.0.0.1:") {
		t.Fatal("only loopback control permitted")
	}
	controlTarget := control.HTTPTestServer.URL
	var via *meshProxyFixture
	if throughProxy {
		relay := control.DERPMap.Regions[1].Nodes[0]
		via = runMeshProxy(t, control.HTTPTestServer.Listener.Addr().(*net.TCPAddr).Port, relay.DERPPort)
		controlTarget = fmt.Sprintf("http://127.0.0.1:%d", via.controlPort)
		relay.DERPPort = via.relayPort
	}
	start := func(dir, name string) *service {
		s, err := makeServer(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		s.ControlURL = controlTarget
		if name == "cake-alpha" || name == "cake-beta" || name == "cake-third" {
			localClient, err := s.LocalClient()
			if err != nil {
				t.Fatal(err)
			}
			for ctx.Err() == nil {
				st, err := localClient.StatusWithoutPeers(ctx)
				if err == nil && st.BackendState == "Running" {
					break
				}
				if err == nil && st.AuthURL != "" {
					if st.BackendState != "NeedsLogin" || !strings.HasPrefix(st.AuthURL, control.HTTPTestServer.URL+"/auth/") {
						t.Fatal("unexpected test login")
					}
					b, _ := json.Marshal(statusView(st))
					if strings.Contains(string(b), st.AuthURL) || loginPattern.MatchString(st.AuthURL) {
						t.Fatal("test URL escaped allowlist")
					}
					if !control.CompleteAuth(st.AuthURL) {
						t.Fatal("cannot confirm enrollment")
					}
					t.Log("simulated independent login on local test control")
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
		}
		if _, err = s.Up(ctx); err != nil {
			t.Fatalf("local connection: %v", err)
		}
		lc, err := s.LocalClient()
		if err != nil {
			t.Fatal(err)
		}
		if !s.Sys().IsNetstack() {
			t.Fatal("unexpected TUN")
		}
		return &service{dir: dir, server: s, client: lc}
	}
	aDir := t.TempDir()
	a := start(aDir, "cake-alpha")
	defer a.stop()
	b := start(t.TempDir(), "cake-beta")
	defer b.stop()
	wait := func(from *service) request {
		diag := "empty"
		for ctx.Err() == nil {
			st, err := from.client.Status(ctx)
			if err == nil {
				projected, _ := json.Marshal(statusView(st))
				diag = string(projected)
				for _, p := range st.Peer {
					q := request{Peer: string(p.ID), Self: string(st.Self.ID), Address: privateIP(p).String(), Owner: int64(st.Self.UserID)}
					if _, err = verify(st, q, true); err == nil {
						return q
					}
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("not ready on test network: %s", diag)
		return request{}
	}
	q := wait(a)
	reverse := wait(b)
	if q.Peer != reverse.Self || q.Self != reverse.Peer {
		t.Fatal("peer mismatch")
	}
	t.Log("two distinct embedded, same-owner devices discovered")
	pong, err := ping(ctx, a.client, q)
	if err != nil || pong["kind"] == "timeout" {
		t.Fatalf("connectivity check %v %v", pong, err)
	}
	t.Log("private network ping", pong["kind"])
	if via != nil && (pong["kind"] != "relay" || via.controlBytes.Load() == 0 || via.relayBytes.Load() == 0) {
		t.Fatal("control and relay must traverse the test proxy, without direct UDP")
	}
	status, err := a.process(request{Op: "status"}, nil, io.Discard)
	if err != nil || status["canReceive"] != true {
		t.Fatal("missing file capability")
	}
	testDesktopStream(t, a, b, q)
	t.Log("fixed-port remote desktop channel validated with loopback test data only")
	send := func(payload []byte) error {
		data := bufio.NewReader(bytes.NewReader(payload))
		q.Op = "send"
		q.Name = "local-test.txt"
		q.Size = int64(len(payload))
		_, err := a.process(q, data, io.Discard)
		return err
	}
	data := bytes.Repeat([]byte("CakeNet fixture\n"), 2300)
	dropgate.Set(false)
	if send(data) == nil {
		t.Fatal("no consent")
	}
	if f, err := b.client.WaitingFiles(ctx); err != nil || len(f) > 0 {
		t.Fatal("unexpected file")
	}
	t.Log("closed inbox refused incoming data")
	reverse.Op = "receive"
	reverse.Enable = true
	if _, err = b.process(reverse, nil, io.Discard); err != nil {
		t.Fatal("open inbox")
	}
	if err := send(data); err != nil {
		t.Fatalf("simulated Taildrop: %v", err)
	}
	items, err := b.client.WaitingFiles(ctx)
	if err != nil || len(items) != 1 {
		t.Fatalf("unexpected receipt count %d %v", len(items), err)
	}
	reverse.Op = "fetch"
	reverse.Name = q.Name
	reverse.Size = q.Size
	var target bytes.Buffer
	if _, err = b.process(reverse, nil, &target); err != nil {
		t.Fatal(err)
	}
	_, got, ok := bytes.Cut(target.Bytes(), []byte("\n"))
	if !ok || !bytes.Equal(got, data) {
		t.Fatal("incorrect file content")
	}
	reverse.Op = "remove"
	if _, err = b.process(reverse, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if files, err := b.client.WaitingFiles(ctx); err != nil || len(files) > 0 {
		t.Fatal("unacknowledged file")
	}
	t.Log("Taildrop transferred, retrieved and verified the exact fixture")
	third := start(t.TempDir(), "cake-third")
	defer third.stop()
	testOrcaChannels(t, control, a, b, third, q, via)
	a.stop()
	reopened := start(aDir, "cake-alpha")
	defer reopened.stop()
	later := wait(reopened)
	if later.Self != q.Self {
		t.Fatal("unexpected replacement identity")
	}
	t.Log("reopened with original DPAPI-protected identity")
}
func testDesktopStream(t *testing.T, a, b *service, q request) {
	t.Helper()
	// This listener is accessible only through the isolated userspace tailnet.
	// There is no OS RDP server, logon or credential exchange in this test.
	l, err := b.server.Listen("tcp", ":3389")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	q.Op = "desktop"
	first, err := a.process(q, nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer a.desktop.stop()
	port := first["port"].(int)
	client, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(10 * time.Second))
	q.Op = "accept"
	origin, err := a.process(q, nil, io.Discard)
	if err != nil || origin["source"] != client.LocalAddr().(*net.TCPAddr).Port {
		t.Fatal("peer verification")
	}
	if a.desktop.active != nil {
		t.Fatal("forwarded before confirmation")
	}
	q.Op = "allow"
	if _, err = a.process(q, nil, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err = a.process(q, nil, io.Discard); err == nil {
		t.Fatal("authorization reused")
	}
	remote, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	remote.SetDeadline(time.Now().Add(6 * time.Second))
	text := []byte("fixture")
	buf := make([]byte, len(text))
	for i := 0; i < 2; i++ {
		if _, err = client.Write(text); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(remote, buf); err != nil || !bytes.Equal(text, buf) {
			t.Fatal("loopback channel content")
		}
		client, remote = remote, client
	}
}
