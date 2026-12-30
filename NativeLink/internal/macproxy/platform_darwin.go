package macproxy

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-macos/keychain"
)

func NewMac(dir string, openIP func(string) error, stopIP func()) (*Controller, error) {
	eng, e := macEngine()
	if e != nil {
		return nil, errVault
	}
	const service = "CakeNet"
	const account = "mac-library-key.v1"
	key, e := keychain.Get(service, account)
	if errors.Is(e, keychain.ErrNotFound) {
		// Never replace a missing key if any (even unreadable) prior vault exists.
		if _, err := os.Lstat(filepath.Join(dir, VaultFile)); !errors.Is(err, os.ErrNotExist) {
			return nil, errVault
		}
		key = make([]byte, 32)
		rand.Read(key)
		e = keychain.Set(service, account, key)
	}
	defer clear(key)
	if e != nil {
		return nil, errVault
	}
	vault, lib, e := OpenVault(dir, key)
	if e != nil {
		return nil, errVault
	}
	b := backend{inspect: selfCheck, openIP: openIP, stopIP: stopIP, run: eng.run, validate: eng.validate, probe: eng.probe, download: eng.download, save: vault.save, copy: copyLink, app: pickApp, database: readV2}
	return newController(b, lib), nil
}
func pick(ctx context.Context, script string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	data, e := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).Output()
	if e != nil {
		return ""
	}
	path := strings.TrimSuffix(string(data), "\n")
	if !filepath.IsAbs(path) || !clean(path, 2048) {
		return ""
	}
	return path
}
func pickApp(ctx context.Context) string {
	path := pick(ctx, `POSIX path of (choose application with prompt "选择要添加分流规则的应用" as alias)`)
	if !strings.HasSuffix(strings.TrimSuffix(path, "/"), ".app") {
		return ""
	}
	return path
}
func copyLink(ctx context.Context, link string) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/pbcopy")
	cmd.Stdin = strings.NewReader(link)
	return cmd.Run()
}
func dbRows(ctx context.Context, file, query string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/sqlite3", "-batch", "-readonly", "-safe", "-json", "-init", "/dev/null", file, "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; "+query)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/empty", "LC_ALL=C"}
	out, e := cmd.StdoutPipe()
	if e != nil || cmd.Start() != nil {
		return nil, errInput
	}
	b, e := readLimited(out, 24<<20)
	if e != nil {
		cmd.Process.Kill()
	}
	if cmd.Wait() != nil || e != nil {
		return nil, errInput
	}
	return b, nil
}
func readV2(ctx context.Context) (snapshot, error) {
	file := pick(ctx, `POSIX path of (choose file with prompt "先退出 v2rayN，再选择 guiNDB.db。只读导入，不会更新订阅。")`)
	info, e := os.Lstat(file)
	if e != nil || !info.Mode().IsRegular() || !strings.EqualFold(filepath.Ext(file), ".db") || info.Size() > 128<<20 {
		return snapshot{}, errInput
	}
	if st, err := os.Stat(file + "-wal"); err == nil && st.Size() > 0 {
		return snapshot{}, errInput
	}
	subs, e := dbRows(ctx, file, "SELECT * FROM SubItem ORDER BY Sort LIMIT 257;")
	if e != nil {
		return snapshot{}, errInput
	}
	defer clear(subs)
	nodes, e := dbRows(ctx, file, "SELECT * FROM ProfileItem LIMIT 5001;")
	if e != nil {
		return snapshot{}, errInput
	}
	defer clear(nodes)
	end, e := os.Lstat(file)
	if e != nil || !os.SameFile(info, end) || info.Size() != end.Size() || info.ModTime() != end.ModTime() {
		return snapshot{}, errInput
	}
	return parseDB(subs, nodes)
}

func selfCheck() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	lines := []string{"平台 · macOS " + runtime.GOARCH}
	if eng, e := macEngine(); e == nil && eng.check(ctx, []byte(`{"log":{"loglevel":"none"},"outbounds":[{"protocol":"blackhole"}]}`)) == nil {
		lines = append(lines, "Xray · 完整性及离线检查通过")
	} else {
		lines = append(lines, "Xray · 运行或完整性检查失败")
	}
	if verified(binaryPath("network"), agentHash) {
		lines = append(lines, "网络辅助程序 · 完整性通过")
	} else {
		lines = append(lines, "网络辅助程序 · 无法核验")
	}
	if systemProxy(inspect(ctx, "/usr/sbin/scutil", "--proxy")) {
		lines = append(lines, "系统代理 · 已启用或无法确认")
	} else {
		lines = append(lines, "系统代理 · 未启用")
	}
	return lines
}
