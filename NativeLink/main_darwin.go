package main

import (
	"cakenet.local/link/internal/macproxy"
	"context"
	"golang.org/x/sys/unix"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

func warn() {
	exec.Command("/usr/bin/osascript", "-e", `display alert "CakeNet" message "无法启动。请检查登录钥匙串权限、浏览器和本机网络权限，然后重新打开 CakeNet。"`).Run()
}
func run() error {
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	dir := filepath.Join(home, "Library", "Application Support", "CakeNet")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return badState
	}
	lock, e := os.OpenFile(filepath.Join(dir, "active.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer lock.Close()
	sock := filepath.Join(dir, "show.sock")
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		existing, e := net.DialTimeout("unix", sock, time.Second)
		if e != nil {
			return e
		}
		return existing.Close()
	}
	os.Remove(sock)
	reopen, e := net.Listen("unix", sock)
	if e != nil {
		return e
	}
	defer reopen.Close()
	s := &service{dir: dir, listen: true}
	if e = s.start(); e != nil {
		return e
	}

	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer ln.Close()
	done := make(chan struct{})
	var once sync.Once
	defer s.stop()
	panel := &dashboard{host: ln.Addr().String(), process: s.process, quit: func() { once.Do(func() { close(done) }) }}
	proxy, proxyErr := macproxy.NewMac(dir, openIP, func() { endWindow(checkWindowID) })
	if proxyErr == nil {
		s.importer = proxy
		defer proxy.Close()
		panel.network = func(data []byte) map[string]any { return proxy.Handle(data, s.disconnect) }
		panel.process = func(q request) (result, error) {
			if (q.Op == "connect" || q.Op == "pair") && !proxy.AllowsLink() {
				return result{"ok": false, "error": "请先关闭代理，或使用按需代理并允许设备直连。"}, nil
			}
			return s.process(q)
		}
	} else {
		panel.network = func([]byte) map[string]any {
			return map[string]any{"ok": false, "error": "节点库或内核不可用。请检查登录钥匙串与安装包，设备互联仍可使用。"}
		}
	}
	if err := panel.loadAssets(); err != nil {
		return err
	}
	server := &http.Server{Handler: panel, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16384}
	defer server.Close()
	var openMu sync.Mutex
	var lastOpen time.Time
	opened := func() {
		openMu.Lock()
		defer openMu.Unlock()
		select {
		case <-done:
			return
		default:
		}
		if time.Since(lastOpen) < 1500*time.Millisecond {
			return
		}
		lastOpen = time.Now()
		ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if exec.CommandContext(ctx, "/usr/bin/open", panel.url()).Run() != nil {
			warn()
		}
	}
	go func() {
		for {
			c, e := reopen.Accept()
			if e != nil {
				return
			}
			c.Close()
			opened()
		}
	}()
	stopProxy := func() {
		if proxy != nil {
			proxy.StopProxy()
		}
	}
	phase := func() string {
		if proxy == nil {
			return "unavailable"
		}
		return proxy.Phase()
	}
	return menu(opened, panel.quit, stopProxy, phase, func() <-chan struct{} {
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			go func() { server.Serve(ln); panel.quit() }()
			go opened()
			quit, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			tick := time.NewTicker(3 * time.Second)
			defer tick.Stop()
		loop:
			for {
				select {
				case <-tick.C:
					panel.mu.Lock()
					if s.node != nil && !localLAN(s.cfg.Endpoint) {
						s.disconnect()
					}
					s.status()
					panel.mu.Unlock()
				case <-done:
					break loop
				case <-quit.Done():
					panel.quit()
					break loop
				}
			}
			reopen.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			server.Shutdown(ctx)
			server.Close()
			panel.mu.Lock()
			panel.nonce, panel.token = "", ""
			s.stop()
			panel.mu.Unlock()
			if proxy != nil {
				proxy.Close()
			}
			finishProfiles()
			os.Remove(sock)
		}()
		return finished
	})
}
func main() {
	log.SetOutput(io.Discard)
	if len(os.Args) == 2 && (os.Args[1] == "--network-session" || os.Args[1] == "--network-job") {
		os.Exit(macproxy.Worker(os.Args[1] == "--network-session"))
	}
	if run() != nil {
		warn()
	}
}
