package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/go-winio"
	"golang.org/x/crypto/ssh"
)

func TestSSHResumeExpiry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &sshSession{ctx: ctx, cancel: cancel, expires: time.Now().UTC().Add(-time.Minute)}
	if s.allowed(ctx) || ctx.Err() == nil || s.status()["issue"] != "expired" {
		t.Fatal("wall-clock expiration must revoke the session even if its relative timer has not fired")
	}
}

func TestSSHBanner(t *testing.T) {
	for _, bad := range []string{"SSH-1.99-x\r\n", "SSH-2.0-\r\n", "SSH-2.0- bad\r\n", "SSH-2.0-a\n", "SSH-2.0-a\x00\r\n", "SSH-2.0-" + strings.Repeat("x", 246) + "\r\n", "GET / HTTP/1.1\r\n", "\x05\x01\x00"} {
		if _, e := sshBanner(bufio.NewReader(strings.NewReader(bad))); e == nil {
			t.Fatal("accepted invalid banner")
		}
	}
	raw := "SSH-2.0-OpenSSH_9.9 test\r\n"
	r := bufio.NewReader(strings.NewReader(raw + "payload"))
	id, e := sshBanner(r)
	p, _ := io.ReadAll(r)
	if e != nil || string(id) != raw || string(p) != "payload" {
		t.Fatal("SSH first packet damaged")
	}
}

func sshTicket(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func TestSSHPipe(t *testing.T) {
	key := sshTicket(t)
	l, e := winio.ListenPipe(`\\.\pipe\CakeNet-Ssh-`+key, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	if _, e = desktopPipe(ctx, key, uint32(os.Getpid())+1); e == nil {
		t.Fatal("accepted wrong broker PID")
	}
	if _, e = desktopPipe(ctx, "..", uint32(os.Getpid())); e == nil {
		t.Fatal("bad pipe name")
	}
	c, e := desktopPipe(ctx, key, uint32(os.Getpid()))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e = c.SetDeadline(time.Now().Add(2 * time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e = c.Write([]byte("echo")); e != nil {
		t.Fatal(e)
	}
	line := make([]byte, 4)
	if _, e = io.ReadFull(c, line); e != nil || string(line) != "echo" {
		t.Fatal("local pipe echo failed", e)
	}
}

func sshFixtureKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return signer
}

// A real SSH transport and host-key check, with single-use test identities and
// an echo-only global request. There is no shell, forwarding or production key.
func openFixtureSSH(t *testing.T, ctx context.Context, a, b, third *service, q request) *ssh.Client {
	t.Helper()
	host, user := sshFixtureKey(t), sshFixtureKey(t)
	config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "fixture" || !bytes.Equal(key.Marshal(), user.PublicKey().Marshal()) {
			return nil, noPeer
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	var calls atomic.Int32
	serve := func(server net.Conn) {
		calls.Add(1)
		go func() {
			defer server.Close()
			server.SetDeadline(time.Now().Add(35 * time.Second))
			session, channels, requests, e := ssh.NewServerConn(server, config)
			if e != nil {
				return
			}
			defer session.Close()
			go func() {
				for ch := range channels {
					ch.Reject(ssh.Prohibited, "fixture")
				}
			}()
			for req := range requests {
				req.Reply(req.Type == "echo", req.Payload)
			}
		}()
	}
	broker := func(ctx context.Context) (net.Conn, error) {
		server, link := net.Pipe()
		serve(server)
		return link, nil
	}
	q.Enable = true
	q.Broker = sshTicket(t)
	for _, bad := range []request{
		func() request { f := q; f.Peer = "unselected"; return f }(),
		func() request { f := q; f.Enable = false; return f }(),
		func() request { f := q; f.Owner++; return f }(),
		func() request { f := q; f.Broker = "invalid"; return f }(),
	} {
		if a.startSSH(ctx, bad, broker) == nil {
			t.Fatal("invalid SSH consent")
		}
	}
	if os.Getenv("CAKENET_TEST_SSH_CROSS") == "1" {
		// The test desktop owns the other side of the same production named
		// pipe used by CakeNet. No test control verbs are in the released core.
		entry, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { entry.Close() })
		go func() {
			for {
				server, e := entry.Accept()
				if e != nil {
					return
				}
				serve(server)
			}
		}()
		fmt.Println("CAKENET_TEST_LISTEN", entry.Addr().(*net.TCPAddr).Port)
		if _, e = fmt.Fscanln(os.Stdin, &q.Broker); e != nil || !pipeTicket.MatchString(q.Broker) {
			t.Fatal("desktop not ready", e)
		}
		q.Op = "sshStart"
		response, e := a.process(q, nil, io.Discard)
		if e != nil || response["port"] != sshEntry {
			t.Fatal("SSH start via desktop pipe", e)
		}
	} else if e := a.startSSH(ctx, q, broker); e != nil {
		t.Fatal("SSH start", e)
	}
	if e := a.startSSH(ctx, q, broker); e == nil {
		t.Fatal("second session replaced SSH")
	}
	address := netip.AddrPortFrom(a.ssh.self, sshEntry)
	dial := func(src *service) net.Conn {
		t.Helper()
		request, done := context.WithTimeout(ctx, 4*time.Second)
		defer done()
		c, e := src.server.Sys().Dialer.Get().NetstackDialTCP(request, address)
		if e != nil {
			t.Fatal("test entry unavailable", e)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		return c
	}
	for _, test := range []struct {
		src   *service
		hello string
	}{{third, "SSH-2.0-test\r\n"}, {b, "GET / HTTP/1.1\r\n\r\n"}, {b, "\x05\x01\x00\r\n"}} {
		denied := dial(test.src)
		denied.SetDeadline(time.Now().Add(2 * time.Second))
		denied.Write([]byte(test.hello))
		var buf [1]byte
		n, e := denied.Read(buf[:])
		denied.Close()
		if n != 0 || e == nil || calls.Load() != 0 {
			t.Fatal("unauthorized attempt reached SSH server")
		}
	}
	c := dial(b)
	transport, channels, requests, e := ssh.NewClientConn(c, "fixture:22", &ssh.ClientConfig{
		User: "fixture", HostKeyCallback: ssh.FixedHostKey(host.PublicKey()), Auth: []ssh.AuthMethod{ssh.PublicKeys(user)},
	})
	if e != nil {
		c.Close()
		t.Fatal("SSH handshake", e)
	}
	c.SetDeadline(time.Now().Add(34 * time.Second))
	if calls.Load() != 1 {
		t.Fatal("unexpected SSH access count")
	}
	t.Log("verified SSH identities through the selected Mac, rejected a third device, HTTP and SOCKS")
	return ssh.NewClient(transport, channels, requests)
}

func checkFixtureSSH(t *testing.T, c *ssh.Client) {
	t.Helper()
	payload := bytes.Repeat([]byte("private fixture"), 1000)
	ok, answer, e := c.SendRequest("echo", true, payload)
	if e != nil || !ok || !bytes.Equal(answer, payload) {
		t.Fatal("SSH echo", e)
	}
}
func closedFixtureSSH(t *testing.T, c *ssh.Client) {
	t.Helper()
	ch := make(chan struct{})
	go func() { c.Wait(); close(ch) }()
	select {
	case <-ch:
	case <-time.After(4 * time.Second):
		t.Fatal("SSH connection survived revocation")
	}
	c.Close()
}
