package main

import (
	"bufio"
	"bytes"
	"cakenet.local/link/internal/librarysync"
	"cakenet.local/link/internal/macproxy"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/site"
	"cakenet.local/link/internal/trust"
)

// The desktop test is the sole parent. The production worker never reads a
// test ticket, runs a test listener, or launches a proxy.
func fixtureListener(t *testing.T) net.Listener {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func fixtureBroker(t *testing.T, l net.Listener) (link.Dial, *lease) {
	t.Helper()
	fmt.Println("CAKENET_TEST_LISTEN", l.Addr().(*net.TCPAddr).Port)
	var ticket string
	if _, e := fmt.Fscanln(os.Stdin, &ticket); e != nil {
		t.Fatal("test parent not available")
	}
	d, v, e := broker(ticket, time.Minute)
	if e != nil {
		t.Fatal("test desktop did not accept lifetime pipe")
	}
	t.Cleanup(v.close)
	return d, v
}

// Keep a completely independent pinned Xray connection moving synthetic
// bytes while the desktop operates both brokers. No TUN or OS settings.
func loopbackXray(t *testing.T) func() {
	t.Helper()
	path, err := filepath.Abs("../work/dependencies/xray/xray.exe")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || fmt.Sprintf("%X", sha256.Sum256(data)) != "AE822A90C80378365C4656B6606B3F226D36AA7CD4C1255C37FB8F031FCAB3EB" {
		t.Fatal("not the fixture binary")
	}
	echo, port := fixtureListener(t), fixtureListener(t)
	go func() {
		c, e := echo.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	dest := port.Addr().String()
	config := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"network":"tcp","address":"127.0.0.1","port":%d}}],"outbounds":[{"protocol":"freedom"}]}`, port.Addr().(*net.TCPAddr).Port, echo.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	cmd := exec.CommandContext(ctx, path, "run", "-config", "stdin:")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdin = bytes.NewBufferString(config)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot"), "TEMP=" + cmd.Dir, "TMP=" + cmd.Dir}
	port.Close()
	if e := cmd.Start(); e != nil {
		cancel()
		t.Fatal(e)
	}
	t.Cleanup(func() { cancel(); cmd.Wait() })
	var c net.Conn
	until := time.Now().Add(6 * time.Second)
	for {
		c, err = net.DialTimeout("tcp4", dest, time.Second)
		if err == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatal("Xray loopback")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Cleanup(func() { c.Close() })
	return func() {
		t.Helper()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		const probe = "synthetic proxy data"
		var got [len(probe)]byte
		if _, e := io.WriteString(c, probe); e != nil {
			t.Fatal(e)
		}
		if _, e := io.ReadFull(c, got[:]); e != nil || string(got[:]) != probe {
			t.Fatal("proxy interrupted", e)
		}
	}
}

func desktopLibrary(t *testing.T, m, other *service, store *macproxy.Controller, pass int, probe func()) {
	t.Helper()
	fmt.Println("CAKENET_TEST_LIBRARY")
	var ticket string
	var size int
	if _, e := fmt.Fscanln(os.Stdin, &ticket, &size); e != nil || size < 1000 {
		t.Fatal("library broker unavailable")
	}
	send := request{Op: "librarySend", Enable: true, Self: trust.Fingerprint(m.cfg.Identity.Cert), Peer: trust.Fingerprint(m.cfg.Peer),
		Broker: ticket, Library: &librarysync.Info{Nodes: 171, Groups: 2, Feeds: 2, Size: size}}
	if _, e := m.process(send); e != nil {
		t.Fatal("could not start library offer")
	}
	deadline := time.Now().Add(6 * time.Second)
	wait := func(app *service, phase string) *librarysync.Status {
		t.Helper()
		for time.Now().Before(deadline) {
			status := app.transfer.Status()
			if status != nil && status.Phase == phase {
				return status
			}
			time.Sleep(12 * time.Millisecond)
		}
		t.Fatalf("library did not reach %s (sender %#v, receiver %#v)", phase, m.transfer.Status(), other.transfer.Status())
		return nil
	}
	pending := wait(other, "waiting")
	if pending.Nodes != 171 || pending.Groups != 2 || pending.Feeds != 2 {
		t.Fatal("wrong totals")
	}
	choice := request{Op: "libraryAccept", ID: pending.ID, Self: send.Peer, Peer: send.Self}
	if _, e := other.process(choice); e == nil {
		t.Fatal("omitted consent was accepted")
	}
	choice.Enable = true
	probe()
	if _, e := other.process(choice); e != nil {
		t.Fatal("offer not accepted")
	}
	result := wait(m, "done")
	if result.Added != 171*(1-pass) || result.NewGroups != 2*(1-pass) || result.NewFeeds != 2*(1-pass) {
		t.Fatal("totals")
	}
	if _, e := other.process(choice); e == nil {
		t.Fatal("duplicate acceptance")
	}
	view := store.Handle([]byte("{\"op\":\"view\"}"), nil)
	all := view["nodes"].([]map[string]any)
	teams := view["groups"].([]map[string]any)
	if len(all) != 171 || len(teams) != 2 || all[0]["name"] != "自用别名" || all[0]["favorite"] != true || all[1]["hops"] != 2 || teams[0]["viaNode"] != true || teams[0]["hours"] != 0 || view["selected"] != "" {
		t.Fatal("Library merge changed settings or dropped metadata")
	}
	raw, _ := json.Marshal([]any{m.status(), other.status(), view})
	for _, b := range []string{ticket, "fixture-value-", "fixture.example.test", "fixture-user", "not-exported"} {
		if bytes.Contains(raw, []byte(b)) {
			t.Fatal("secret reached a control page")
		}
	}
	probe()
}

func TestDesktopPair(t *testing.T) {
	if os.Getenv("CAKENET_TEST_SSH_CROSS") != "1" {
		t.Skip("only from the desktop test harness")
	}
	for _, withProxy := range []bool{false, true} {
		t.Run(fmt.Sprintf("proxy-%v", withProxy), func(t *testing.T) {
			probe := func() {}
			if withProxy {
				probe = loopbackXray(t)
			}
			probe()
			a, e := trust.New(trust.Device)
			if e != nil {
				t.Fatal(e)
			}
			b, e := trust.New(trust.Device)
			if e != nil {
				t.Fatal(e)
			}
			win, e := link.New(a, b.Cert, false)
			if e != nil {
				t.Fatal(e)
			}
			m := service{node: win, active: true, grants: map[string]*lease{}}
			defer m.stop()
			mac, e := link.New(b, a.Cert, true)
			if e != nil {
				t.Fatal(e)
			}
			other := service{node: mac, active: true, listen: true}
			defer mac.Close()
			store, err := macproxy.BrowserFixture(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			m.cfg = settings{Identity: a, Peer: b.Cert, Endpoint: "192.168.20.5"}
			other.cfg = settings{Identity: b, Peer: a.Cert, Endpoint: "192.168.20.5"}
			other.importer = store
			m.initTransfer(win)
			other.initTransfer(mac)
			defer other.transfer.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			direct, ssh := fixtureListener(t), fixtureListener(t)
			web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != "portal.test" || r.Method != "POST" || r.FormValue("fixture") != "sample" {
					http.Error(w, "invalid", 403)
					return
				}
				io.WriteString(w, "approved")
			}))
			defer web.Close()
			d, control := fixtureBroker(t, direct)
			defer control.close()
			toSSH, slease := fixtureBroker(t, ssh)
			toWeb, wlease := fixtureBroker(t, web.Listener)
			sid, e := m.publish("ssh", "", toSSH, slease)
			if e != nil {
				t.Fatal(e)
			}
			wid, e := m.publish("web", "http://portal.test", toWeb, wlease)
			if e != nil {
				t.Fatal(e)
			}
			go func() {
				c, e := ssh.Accept()
				if e != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(15 * time.Second))
				io.WriteString(c, "SSH-2.0-Server\r\n")
				r := bufio.NewReader(c)
				if s, e := r.ReadString('\n'); e != nil || s != "SSH-2.0-Client\r\n" {
					return
				}
				io.Copy(c, r)
			}()
			go func() {
				c, e := direct.Accept()
				if e == nil {
					mac.Attach(ctx, c, "direct")
				}
			}()
			c, e := d(ctx)
			if e != nil {
				t.Fatal(e)
			}
			go win.Attach(ctx, c, "direct")
			for len(other.view().Remote) != 2 || !win.Present("direct") {
				if ctx.Err() != nil {
					t.Fatal("encrypted desktop route unavailable")
				}
				time.Sleep(15 * time.Millisecond)
			}
			item, ok := mac.Find("ssh")
			if !ok || item.ID != sid {
				t.Fatal("SSH grant")
			}
			tunnel, e := mac.Open(ctx, item)
			if e != nil {
				t.Fatal(e)
			}
			defer tunnel.Close()
			tunnel.SetDeadline(time.Now().Add(14 * time.Second))
			io.WriteString(tunnel, "SSH-2.0-Client\r\nhello\n")
			r := bufio.NewReader(tunnel)
			for _, want := range []string{"SSH-2.0-Server\r\n", "hello\n"} {
				if actual, e := r.ReadString('\n'); e != nil || actual != want {
					t.Fatal("SSH identity or data", e)
				}
			}
			probe()
			desktopLibrary(t, &m, &other, store, 0, probe)
			desktopLibrary(t, &m, &other, store, 1, probe)
			other.entries = make(map[string]*site.Entry)
			res, e := other.openPage(wid, func(net.Conn) bool { return true })
			if e != nil {
				t.Fatal(e)
			}
			defer other.entries[wid].Close()
			defer endWindow(wid)
			proxy, e := url.Parse("http://" + res["local"].(string))
			if e != nil {
				t.Fatal(e)
			}
			client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 5 * time.Second}
			resp, e := client.PostForm("http://portal.test/sign-in", url.Values{"fixture": {"sample"}})
			if e != nil {
				t.Fatal(e)
			}
			got, e := io.ReadAll(resp.Body)
			resp.Body.Close()
			if e != nil || resp.StatusCode != 200 || string(got) != "approved" {
				t.Fatal("desktop HTTP request", resp.StatusCode, e)
			}
			m.revoke(wid)
			io.WriteString(tunnel, "still live\n")
			if s, e := r.ReadString('\n'); e != nil || s != "still live\n" {
				t.Fatal("SSH interrupted on independent web revoke", e)
			}
			probe()
			m.revoke(sid)
			if _, e := r.ReadByte(); e != io.EOF {
				t.Fatal("revoked SSH", e)
			}
			if !mac.Present("direct") {
				t.Fatal("transport unexpectedly stopped")
			}
			probe()
		})
	}
}
