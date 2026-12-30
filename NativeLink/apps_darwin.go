package main

import (
	"context"
	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func bindInterface(name string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, rc syscall.RawConn) error {
		nic, e := net.InterfaceByName(name)
		if e != nil || nic.Index <= 0 {
			return noPeer
		}
		var cause error
		if e = rc.Control(func(fd uintptr) { cause = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, nic.Index) }); e != nil {
			return e
		}
		return cause
	}
}
func checkedApp(path string) bool {
	ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
	defer stop()
	return exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "-R", "=anchor apple generic", path).Run() == nil
}

type macWindow struct {
	cmd  *exec.Cmd
	done chan struct{}
}

var openSites = struct {
	sync.Mutex
	windows map[string]*macWindow
}{windows: map[string]*macWindow{}}

// Wait for the isolated browser profiles to be removed before AppKit exits.
// After the dashboard shuts down it can no longer launch another window.
var profileCleanup sync.WaitGroup

func finishProfiles() {
	done := make(chan struct{})
	go func() { profileCleanup.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(7 * time.Second):
	}
}
func browserPath() string {
	for _, name := range []string{"Google Chrome", "Microsoft Edge", "Brave Browser", "Chromium"} {
		app := "/Applications/" + name + ".app"
		path := app + "/Contents/MacOS/" + name
		if stat, e := os.Lstat(path); e == nil && stat.Mode().IsRegular() && checkedApp(app) {
			return path
		}
	}
	return ""
}

const checkWindowID = "check-ip"

func openIP(id string) error {
	location := map[string]string{
		"IPCheck.ing": "https://ipcheck.ing/", "DNSLeakTest": "https://www.dnsleaktest.com/", "Test-IPv6": "https://test-ipv6.com/",
		"BrowserLeaks": "https://browserleaks.com/webrtc", "Ping0": "https://ping0.cc/", "IPQualityScore": "https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test",
	}[id]
	if location == "" {
		return noPeer
	}
	endWindow(checkWindowID)
	return startProfile(checkWindowID, []string{"--new-window", location})
}
func openWindow(id, origin, endpoint string) error {
	return startProfile(id, []string{"--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
		"--proxy-server=http://" + endpoint, "--proxy-bypass-list=<-loopback>", "--new-window", origin + "/"})
}
func startProfile(id string, args []string) error {
	browser := browserPath()
	if browser == "" {
		return noPeer
	}
	dir, e := os.MkdirTemp("", "cakenet-browser-")
	if e != nil {
		return e
	}
	common := []string{"--user-data-dir=" + dir, "--no-first-run", "--no-default-browser-check", "--incognito", "--disable-extensions", "--disable-sync", "--disable-background-mode", "--disable-background-networking"}
	cmd := exec.Command(browser, append(common, args...)...)
	openSites.Lock()
	if cmd.Start() != nil {
		openSites.Unlock()
		os.RemoveAll(dir)
		return noPeer
	}
	w := &macWindow{cmd: cmd, done: make(chan struct{})}
	profileCleanup.Add(1)
	openSites.windows[id] = w
	openSites.Unlock()
	go func() {
		defer profileCleanup.Done()
		cmd.Wait()
		close(w.done)
		if filepath.IsAbs(dir) && strings.HasPrefix(filepath.Base(dir), "cakenet-browser-") {
			os.RemoveAll(dir)
		}
	}()
	return nil
}
func browserClient(id string, c net.Conn) bool {
	openSites.Lock()
	w := openSites.windows[id]
	openSites.Unlock()
	if w == nil {
		return false
	}
	own := w.cmd.Process.Pid
	pid, err := strconv.Atoi(connectionPID(c.RemoteAddr().String(), c.LocalAddr().String()))
	if err != nil {
		return false
	}
	for depth := 0; depth < 5 && pid > 1; depth++ {
		if pid == own {
			return windowAlive(id)
		}
		p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil || p == nil {
			return false
		}
		pid = int(p.Eproc.Ppid)
	}
	return false
}
func windowAlive(id string) bool {
	openSites.Lock()
	w := openSites.windows[id]
	openSites.Unlock()
	if w == nil {
		return false
	}
	select {
	case <-w.done:
		return false
	default:
		return true
	}
}
func endWindow(id string) {
	openSites.Lock()
	w := openSites.windows[id]
	delete(openSites.windows, id)
	openSites.Unlock()
	if w == nil {
		return
	}
	w.cmd.Process.Signal(syscall.SIGTERM)
	go func() {
		select {
		case <-w.done:
		case <-time.After(3 * time.Second):
			w.cmd.Process.Kill()
		}
	}()
}
func connectionPID(from, to string) string {
	_, port, e := net.SplitHostPort(from)
	if e != nil {
		return ""
	}
	fields := strings.Split(output("/usr/sbin/lsof", "-nP", "-a", "-i4TCP:"+port, "-sTCP:ESTABLISHED", "-Fpn"), "\n")
	var pid, owner string
	for _, line := range fields {
		if strings.HasPrefix(line, "p") {
			pid = line[1:]
		}
		if line == "n"+from+"->"+to {
			if owner != "" {
				return ""
			}
			owner = pid
		}
	}
	return owner
}

// Read the kernel's executable path instead of the mutable process name.
var procPath = sync.OnceValue(func() func(int32, *byte, uint32) int32 {
	symbol, e := purego.Dlsym(purego.RTLD_DEFAULT, "proc_pidpath")
	if e != nil || symbol == 0 {
		return nil
	}
	var fn func(int32, *byte, uint32) int32
	purego.RegisterFunc(&fn, symbol)
	return fn
})

func executable(pid string) string {
	v, e := strconv.ParseInt(pid, 10, 32)
	fn := procPath()
	if e != nil || v <= 1 || fn == nil {
		return ""
	}
	var buf [4096]byte
	n := fn(int32(v), &buf[0], uint32(len(buf)))
	if n <= 0 || int(n) >= len(buf) || buf[0] != '/' || buf[n] != 0 {
		return ""
	}
	return string(buf[:n])
}
func macSSHClient(c net.Conn) bool {
	pid := connectionPID(c.RemoteAddr().String(), c.LocalAddr().String())
	return executable(pid) == "/usr/bin/ssh"
}

type macOrca struct{ pid, path, start string }

func orcaOwner() (string, bool) {
	s := output("/usr/sbin/lsof", "-nP", "-a", "-i4TCP:6768", "-sTCP:LISTEN", "-Fpn")
	var pid, owner string
	var public bool
	for _, v := range strings.Split(s, "\n") {
		if strings.HasPrefix(v, "p") {
			pid = v[1:]
		}
		if v == "n127.0.0.1:6768" || v == "n*:6768" {
			if owner != "" {
				return "", false
			}
			owner = pid
			public = v == "n*:6768"
		}
	}
	return owner, public
}
func pinOrca(_ uint32, _ int64) (*macOrca, error) {
	pid, _ := orcaOwner()
	exe := executable(pid)
	home, _ := os.UserHomeDir()
	for _, base := range []string{"/Applications", filepath.Join(home, "Applications")} {
		app := filepath.Join(base, "Orca.app")
		expected := filepath.Join(app, "Contents/MacOS/Orca")
		current, e := os.Stat(exe)
		want, err := os.Stat(expected)
		if e != nil || err != nil || !strings.EqualFold(exe, expected) || !os.SameFile(current, want) || !checkedApp(app) {
			continue
		}
		r := &macOrca{pid, exe, output("/bin/ps", "-p", pid, "-o", "lstart=")}
		if r.alive() {
			return r, nil
		}
	}
	return nil, errOrca
}
func (m *macOrca) alive() bool {
	return m.start != "" && executable(m.pid) == m.path && output("/bin/ps", "-p", m.pid, "-o", "lstart=") == m.start
}
func (m *macOrca) listener() (bool, bool) {
	pid, share := orcaOwner()
	return pid == m.pid, pid == m.pid && share
}
func (m *macOrca) isClient(c net.Conn) bool {
	return c.LocalAddr().String() == orcaLocal && connectionPID(c.RemoteAddr().String(), orcaLocal) == m.pid && m.alive()
}
func (m *macOrca) close() {}
func (m *macOrca) dial(ctx context.Context) (net.Conn, error) {
	if _, enabled := m.listener(); !enabled {
		return nil, errOrca
	}
	c, e := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", orcaBackend)
	if e != nil {
		return nil, e
	}
	if connectionPID(orcaBackend, c.LocalAddr().String()) != m.pid || !m.alive() {
		c.Close()
		return nil, errOrca
	}
	return c, nil
}
