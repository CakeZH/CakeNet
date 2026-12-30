package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"cakenet.local/link/internal/link"
	"cakenet.local/link/internal/site"
	"cakenet.local/link/internal/trust"
	"golang.org/x/sys/windows"
)

func TestRejectInvalidBrowser(t *testing.T) {
	const id = "test.invalid"
	if e := openWindow(id, "", ""); e != nil {
		t.Fatal(e)
	}
	defer endWindow(id)
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &created, &exit, &kernel, &user) != nil {
		t.Fatal("process time")
	}
	birth := int64(created.HighDateTime)<<32 | int64(created.LowDateTime)
	if !windowAlive(id) || bindBrowser(id, windows.GetCurrentProcessId(), birth) || bindBrowser(id, 0, birth) || bindBrowser(id, 1, 0) {
		t.Fatal("non-browser identity accepted")
	}
	endWindow(id)
	if windowAlive(id) {
		t.Fatal("gate remained open")
	}
}

func TestWebViewGatedLogin(t *testing.T) {
	if os.Getenv("CAKENET_TEST_WEBVIEW") != "1" {
		t.Skip("requires freshly built WPF debug host")
	}
	root, e := filepath.Abs("..")
	if e != nil {
		t.Fatal(e)
	}
	win := filepath.Join(root, "FlowRoute/bin/Debug/net10.0-windows/win-x64/CakeNet.exe")
	report := filepath.Join(root, "work/qa/ui-result.txt")
	ctx, cancel := context.WithTimeout(t.Context(), 42*time.Second)
	defer cancel()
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
	m := service{active: true, cfg: settings{Identity: a, Peer: b.Cert, Endpoint: "192.168.50.23"}, node: x, entries: map[string]*site.Entry{}}
	defer m.stop()
	y, e := link.New(b, a.Cert, true)
	if e != nil {
		t.Fatal(e)
	}
	defer y.Close()
	var backend, calls atomic.Int32
	s, _ := site.Parse("http://portal.test")
	id, e := y.Publish("web", s.Origin(), time.Minute, s.Serve(func(c context.Context) (net.Conn, error) {
		port := backend.Load()
		if port < 1024 {
			return nil, noPeer
		}
		calls.Add(1)
		return (&net.Dialer{}).DialContext(c, "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	}))
	if e != nil {
		t.Fatal(e)
	}
	path, ctl := fixtureListener(t), fixtureListener(t)
	left, e := net.Dial("tcp4", path.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	right, e := path.Accept()
	if e != nil {
		t.Fatal(e)
	}
	go x.Attach(ctx, left, "direct")
	go y.Attach(ctx, right, "direct")
	for !x.Present("direct") || !y.Present("direct") {
		if ctx.Err() != nil {
			t.Fatal("link down")
		}
		time.Sleep(15 * time.Millisecond)
	}
	q := request{Op: "webOpen", Self: trust.Fingerprint(a.Cert), Peer: trust.Fingerprint(b.Cert), ID: id}
	res, e := m.process(q)
	if e != nil {
		t.Fatal(e)
	}
	local := res["local"].(string)
	proxy, _ := url.Parse("http://" + local)
	blocked := func() {
		t.Helper()
		client := http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 3 * time.Second}
		r, e := client.Get(s.Origin() + "/")
		if e != nil {
			t.Fatal(e)
		}
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != 403 || !bytes.Contains(body, []byte("独立窗口")) || calls.Load() != 0 {
			t.Fatal("unapproved local process reached shared site")
		}
	}
	blocked()
	_, front, _ := net.SplitHostPort(local)
	start := time.Now()
	child := exec.CommandContext(ctx, win, "--capture")
	child.Dir = root
	child.Env = append(os.Environ(), "CAKENET_TEST_SITE_WINDOW=1", "CAKENET_TEST_GATE="+front+"/"+strconv.Itoa(ctl.Addr().(*net.TCPAddr).Port))
	child.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
	}()
	ctl.(*net.TCPListener).SetDeadline(time.Now().Add(14 * time.Second))
	control, e := ctl.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(8 * time.Second))
	var port uint16
	q.Op = "webBind"
	if _, e = fmt.Fscanln(control, &q.Pid, &q.Birth, &port); e != nil || port < 1024 {
		t.Fatal("binding message")
	}
	rows, e := tcpRows()
	if e != nil {
		t.Fatal(e)
	}
	pid, wide := ownerTable(rows).listener(port)
	if int(pid) != child.Process.Pid || wide {
		t.Fatal("test endpoint is not the debug client")
	}
	if _, e = m.process(q); e != nil {
		t.Fatal("WebView2 pin rejected")
	}
	if _, e = m.process(q); e == nil {
		t.Fatal("cannot replace the active WebView2")
	}
	backend.Store(int32(port))
	blocked()
	if _, e = control.Write([]byte{1}); e != nil {
		t.Fatal(e)
	}
	if e = child.Wait(); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(report)
	if e != nil || !info.ModTime().After(start) {
		t.Fatal("missing UI test report")
	}
	data, e := os.ReadFile(report)
	if e != nil || !strings.Contains(string(data), "ALL PASSED") || calls.Load() < 3 {
		t.Fatalf("authenticated WebView2 login failed, requests %d, %.300s", calls.Load(), data)
	}
	q.Op = "webClose"
	if _, e = m.process(q); e != nil || windowAlive(id) {
		t.Fatal("revocation failed")
	}
	t.Log("unrelated local process rejected before and after binding; actual WebView2 signed in via both pinned devices")
}
