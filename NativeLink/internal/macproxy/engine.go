package macproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const latencyHost = "www.microsoft.com"

type Engine struct {
	path  string
	guard bool
}
type process struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func verified(path, digest string) bool {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128<<20 || len(digest) != 64 {
		return false
	}
	r, e := os.Open(path)
	if e != nil {
		return false
	}
	defer r.Close()
	sum := sha256.New()
	_, e = io.Copy(sum, r)
	return e == nil && strings.EqualFold(hex.EncodeToString(sum.Sum(nil)), digest)
}
func (e Engine) command(ctx context.Context, data []byte, check bool) *exec.Cmd {
	args := []string{"run"}
	if check {
		args = append(args, "-test")
	}
	cmd := exec.CommandContext(ctx, e.path, append(args, "-format", "json", "-c", "stdin:")...)
	cmd.Dir = filepath.Dir(e.path)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	if runtime.GOOS == "windows" {
		cmd.Env = append(cmd.Env, "SYSTEMROOT="+os.Getenv("SYSTEMROOT"))
	}
	cmd.Stdin = bytes.NewReader(data)
	return cmd
}
func (e Engine) check(ctx context.Context, data []byte) error {
	ctx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if e.command(ctx, data, true).Run() != nil {
		return errInput
	}
	return nil
}
func (e Engine) validate(ctx context.Context, items []incoming) error {
	for part := range slices.Chunk(items, 256) {
		if ctx.Err() != nil {
			return errInput
		}
		out := []obj{}
		for i, v := range part {
			s, err := v.Spec.checked()
			if err != nil {
				return err
			}
			out = append(out, s.outbound("n"+strconv.Itoa(i)))
		}
		b, err := json.Marshal(obj{"log": noLog(), "outbounds": out})
		if err != nil || e.check(ctx, b) != nil {
			clear(b)
			return errInput
		}
		clear(b)
	}
	return nil
}
func (e Engine) start(ctx context.Context, data []byte, tun *os.File) (*process, error) {
	cmd := e.command(ctx, data, false)
	if tun != nil {
		cmd.ExtraFiles = []*os.File{tun}
		cmd.Env = append(cmd.Env, "XRAY_TUN_FD=3", "xray.tun.fd=3")
	}
	if runtime.GOOS == "darwin" && e.guard {
		// A supervisor with the same uid terminates the core on parent death.
		self, err := os.Executable()
		if err != nil {
			return nil, errInput
		}
		mode := "--network-job"
		if tun != nil {
			mode = "--network-session"
		}
		cmd.Path = self
		cmd.Args = []string{self, mode}
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	}
	if err := cmd.Start(); err != nil {
		return nil, errInput
	}
	p := &process{cmd: cmd, done: make(chan struct{})}
	go func() { cmd.Wait(); close(p.done) }()
	return p, nil
}
func (p *process) close() { p.cmd.Cancel(); <-p.done }
func (p *process) live() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// These short-lived, password-protected listeners can CONNECT to exactly one
// destination per job. The default route is reject, including during testing.
type endpoint struct {
	Port           int
	User, Password string
}

func (c endpoint) addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(c.Port)) }
func (c endpoint) transport() *http.Transport {
	u := &url.URL{Scheme: "http", Host: c.addr(), User: url.UserPassword(c.User, c.Password)}
	return &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 8 * time.Second}
}
func reserve(n int) ([]endpoint, error) {
	var all []net.Listener
	defer func() {
		for _, ln := range all {
			ln.Close()
		}
	}()
	out := make([]endpoint, n)
	for i := range out {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, errInput
		}
		all = append(all, ln)
		out[i] = endpoint{ln.Addr().(*net.TCPAddr).Port, rand.Text(), rand.Text()}
	}
	return out, nil
}
func isolated(hops [][]Spec, endpoints []endpoint, host, port string) ([]byte, error) {
	if len(hops) == 0 || len(hops) > 24 || len(endpoints) != len(hops) {
		return nil, errInput
	}
	var inputs, rules []obj
	outputs := []obj{deny()}
	for i, path := range hops {
		if len(path) == 0 {
			return nil, errInput
		}
		c := endpoints[i]
		name, tag := "in"+strconv.Itoa(i), "out"+strconv.Itoa(i)+"-"
		inputs = append(inputs, obj{"tag": name, "listen": "127.0.0.1", "port": c.Port, "protocol": "http", "settings": obj{"allowTransparent": false, "users": []obj{{"user": c.User, "pass": c.Password}}}})
		r := obj{"inboundTag": []string{name}, "port": port, "network": "tcp", "outboundTag": tag}
		if validDomain(host) {
			r["domain"] = []string{"full:" + host}
		} else {
			r["ip"] = []string{host}
		}
		rules = append(rules, r)
		outputs = append(outputs, chain(path, tag, "")...)
	}
	return json.Marshal(obj{"log": noLog(), "inbounds": inputs, "outbounds": outputs, "routing": obj{"domainStrategy": "AsIs", "rules": rules}})
}
func (e Engine) listeners(ctx context.Context, paths [][]Spec, host, port string) ([]endpoint, func(), error) {
	cs, err := reserve(len(paths))
	if err != nil {
		return nil, nil, err
	}
	cfg, err := isolated(paths, cs, host, port)
	if err != nil {
		return nil, nil, err
	}
	p, err := e.start(ctx, cfg, nil)
	if err != nil {
		return nil, nil, err
	}
	timeout, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for _, c := range cs {
		for {
			conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(timeout, "tcp4", c.addr())
			if err == nil {
				conn.Close()
				break
			}
			select {
			case <-timeout.Done():
				p.close()
				return nil, nil, errInput
			case <-p.done:
				return nil, nil, errInput
			case <-time.After(30 * time.Millisecond):
			}
		}
	}
	if !p.live() {
		return nil, nil, errInput
	}
	return cs, p.close, nil
}
func (e Engine) download(ctx context.Context, g Group, via []Spec) (parsed, Usage, error) {
	if !g.ViaNode {
		return fetch(ctx, g, directHTTP())
	}
	u, err := url.Parse(g.URL)
	if err != nil || len(via) == 0 {
		return parsed{}, Usage{}, errInput
	}
	path, err := pinForTest(ctx, via)
	if err != nil {
		return parsed{}, Usage{}, errInput
	}
	cs, closeFn, err := e.listeners(ctx, [][]Spec{path}, normalizedHost(u.Hostname()), effectivePort(u))
	if err != nil {
		return parsed{}, Usage{}, err
	}
	defer closeFn()
	return fetch(ctx, g, cs[0].transport())
}
func pinForTest(ctx context.Context, hops []Spec) ([]Spec, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if len(hops) == 0 {
		return nil, errInput
	}
	path := slices.Clone(hops)
	s := path[len(path)-1]
	ip, err := resolvePublic(ctx, s.Host)
	if err != nil {
		return nil, errInput
	}
	if s.Host != ip.String() {
		if s.Security != "none" {
			s.SNI = first(s.SNI, s.Host)
		}
		if s.Network == "grpc" {
			s.Authority = first(s.Authority, s.Host)
		}
		if s.Network == "ws" || s.Network == "httpupgrade" || s.Network == "xhttp" {
			s.HeaderHost = first(s.HeaderHost, s.Host)
		}
		s.Host = ip.String()
	}
	path[len(path)-1] = s
	return path, nil
}

type target struct {
	ID   string
	Path []Spec
}

func measure(ctx context.Context, c endpoint) int {
	ctx, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	client := &http.Client{Transport: c.transport(), CheckRedirect: cancelRedirect}
	defer client.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+latencyHost+"/", nil)
	now := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return -1
	}
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 400 {
		return -1
	}
	return max(1, int(time.Since(now).Milliseconds()))
}
func parallel(ctx context.Context, n int, fn func(int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
			wg.Go(func() {
				defer func() { <-sem }()
				if ctx.Err() == nil {
					fn(i)
				}
			})
		case <-ctx.Done():
		}
	}
	wg.Wait()
}
func (e Engine) probe(ctx context.Context, all []target, report func(string, int)) {
	for batch := range slices.Chunk(all, 24) {
		if ctx.Err() != nil {
			return
		}
		pinned := make([][]Spec, len(batch))
		parallel(ctx, len(batch), func(i int) { pinned[i], _ = pinForTest(ctx, batch[i].Path) })
		valid := []target{}
		for i, path := range pinned {
			if ctx.Err() != nil {
				return
			}
			if len(path) == 0 {
				report(batch[i].ID, -1)
			} else {
				valid = append(valid, target{batch[i].ID, path})
			}
		}
		e.batch(ctx, valid, report)
	}
}
func (e Engine) batch(ctx context.Context, batch []target, report func(string, int)) {
	if ctx.Err() != nil || len(batch) == 0 {
		return
	}
	paths := make([][]Spec, len(batch))
	for i, v := range batch {
		paths[i] = v.Path
	}
	cs, stop, err := e.listeners(ctx, paths, latencyHost, "443")
	if ctx.Err() != nil {
		if stop != nil {
			stop()
		}
		return
	}
	if err != nil {
		if len(batch) == 1 {
			report(batch[0].ID, -1)
			return
		}
		mid := len(batch) / 2
		e.batch(ctx, batch[:mid], report)
		e.batch(ctx, batch[mid:], report)
		return
	}
	defer stop()
	parallel(ctx, len(batch), func(i int) {
		ms := measure(ctx, cs[i])
		if ctx.Err() == nil {
			report(batch[i].ID, ms)
		}
	})
}
