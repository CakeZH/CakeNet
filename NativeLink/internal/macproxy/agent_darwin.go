package macproxy

import (
	"context"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var agentHash string // supplied by the reproducible build after compiling netagent
var coreHashes = map[string]string{
	"amd64": "139ea095c50636b6a6e15a06d0370adf1840a30be0dfc0d9962e248ad095e2c3",
	"arm64": "382a6da7ba6f36ae88bc2e44bc72d2cf2d22c5f8d18e5f7473bc8121b214afad",
}

func binaryPath(prefix string) string {
	self, e := os.Executable()
	if e != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(filepath.Dir(self)), "Helpers", prefix+"-"+runtime.GOARCH)
}
func macEngine() (Engine, error) {
	path := binaryPath("xray")
	if !verified(path, coreHashes[runtime.GOARCH]) {
		return Engine{}, errInput
	}
	return Engine{path: path, guard: true}, nil
}

// A worker is never privileged. It starts only the pinned bundled core and
// ties its lifetime to both an explicit stop and loss of the parent app.
func Worker(tun bool) int {
	parent := os.Getppid()
	if parent <= 1 || os.Geteuid() == 0 {
		return 1
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	eng, e := macEngine()
	if e != nil {
		return 1
	}
	cmd := eng.command(context.Background(), nil, false)
	cmd.Stdin = os.Stdin
	if tun {
		if _, e := unix.GetsockoptString(3, 2, 2); e != nil {
			return 1
		}
		fd := os.NewFile(3, "utun")
		if fd == nil {
			return 1
		}
		defer fd.Close()
		cmd.ExtraFiles = []*os.File{fd}
		cmd.Env = append(cmd.Env, "XRAY_TUN_FD=3", "xray.tun.fd=3")
	}
	if ctx.Err() != nil || os.Getppid() != parent || cmd.Start() != nil {
		return 1
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case e := <-done:
			if e != nil {
				return 1
			}
			return 0
		case <-ctx.Done():
		case <-tick.C:
			if os.Getppid() == parent {
				continue
			}
		}
		cmd.Process.Kill()
		<-done
		return 0
	}
}

type agent struct {
	control *net.UnixConn
	device  *os.File
	iface   string
	done    <-chan struct{}
}

func (a *agent) close() {
	if a.device != nil {
		a.device.Close()
	}
	a.control.SetWriteDeadline(time.Now().Add(time.Second))
	a.control.Write([]byte{'S'})
	a.control.Close()
	select {
	case <-a.done:
	case <-time.After(9 * time.Second):
	}
}
func (a *agent) activate() bool {
	a.control.SetDeadline(time.Now().Add(30 * time.Second))
	defer a.control.SetDeadline(time.Time{})
	if _, e := a.control.Write([]byte{'A'}); e != nil {
		return false
	}
	var b [1]byte
	n, e := a.control.Read(b[:])
	return e == nil && n == 1 && b[0] == 'R'
}
func fromRoot(c *net.UnixConn) bool {
	raw, e := c.SyscallConn()
	if e != nil {
		return false
	}
	valid := false
	e = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		valid = err == nil && cred.Uid == 0
	})
	return e == nil && valid
}
func (a *agent) receive() error {
	c := a.control
	if !fromRoot(c) {
		return errInput
	}
	if _, e := c.Write([]byte{'H'}); e != nil {
		return errInput
	}
	c.SetReadDeadline(time.Now().Add(15 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	var b [1]byte
	oob := make([]byte, unix.CmsgSpace(4))
	n, m, flags, _, e := c.ReadMsgUnix(b[:], oob)
	if e != nil || n != 1 || b[0] != 'F' || flags&unix.MSG_CTRUNC != 0 {
		return errInput
	}
	messages, e := unix.ParseSocketControlMessage(oob[:m])
	if e != nil || len(messages) != 1 {
		return errInput
	}
	fds, e := unix.ParseUnixRights(&messages[0])
	if e != nil || len(fds) != 1 {
		return errInput
	}
	fd := fds[0]
	unix.CloseOnExec(fd)
	name, e := unix.GetsockoptString(fd, 2, 2)
	if e != nil || !regexp.MustCompile(`^utun[0-9]{1,6}$`).MatchString(name) {
		unix.Close(fd)
		return errInput
	}
	a.iface = name
	a.device = os.NewFile(uintptr(fd), name)
	return nil
}

const askScript = `on run argv
 with timeout of 604800 seconds
  do shell script (item 1 of argv) with administrator privileges
 end timeout
end run`

// The one prompt starts a fixed helper from a root-only directory. Verify the
// copy before executing it so changing the source after the prompt cannot
// substitute another executable. No node data or custom arguments enter here.
const rootSetup = `set -eu
umask 077
cd /
d=$(/usr/bin/mktemp -d /private/var/run/cakenet.XXXXXXXX)
trap '/bin/rm -f "$d/Agent"; /bin/rmdir "$d"' EXIT
/bin/cp "$1" "$d/Agent"
/usr/sbin/chown 0:0 "$d/Agent"
/bin/chmod 500 "$d/Agent"
/usr/bin/printf '%s  %s\n' "$2" "$d/Agent" | /usr/bin/shasum -a 256 -c - >/dev/null
"$d/Agent" "$3" "$4" "$5"`

func shellWord(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
func authorize(ctx context.Context) (*agent, error) {
	path := binaryPath("network")
	if !verified(path, agentHash) || !clean(path, 2048) || os.Getuid() == 0 {
		return nil, errInput
	}
	id := rand.Text()
	dir := "/private/tmp/cakenet-" + id
	if os.Mkdir(dir, 0700) != nil {
		return nil, errInput
	}
	defer os.Remove(dir)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: dir + "/control", Net: "unix"})
	if err != nil {
		return nil, errInput
	}
	defer ln.Close()
	args := []string{rootSetup, "CakeNet", path, agentHash, id, strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getpid())}
	for i, v := range args {
		args[i] = shellWord(v)
	}
	line := "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C /bin/sh -c " + strings.Join(args, " ")
	cmd := exec.Command("/usr/bin/osascript", "-e", askScript, line)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	if cmd.Start() != nil {
		return nil, errInput
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done); ln.Close() }()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	ln.SetDeadline(time.Now().Add(2 * time.Minute))
	c, err := ln.AcceptUnix()
	if err != nil {
		cmd.Process.Kill()
		return nil, errInput
	}
	a := &agent{control: c, done: done}
	if a.receive() != nil || ctx.Err() != nil {
		a.close()
		return nil, errInput
	}
	return a, nil
}
