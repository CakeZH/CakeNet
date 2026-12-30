// netagent is a one-session macOS privilege boundary. It has no HTTP server,
// disk configuration, node credentials, DNS client, shell or user-defined
// interface, route, executable or destination. Closing the owner connection
// releases the temporary DNS entry and its utun descriptor.
package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const sysControl = 2

var invalid = errors.New("session refused")
var nameOK = regexp.MustCompile(`^utun[0-9]{1,6}$`)
var idOK = regexp.MustCompile(`^[A-Z2-7]{26}$`)

func owner(c *net.UnixConn, uid, pid int) bool {
	conn, e := c.SyscallConn()
	if e != nil {
		return false
	}
	ok := false
	e = conn.Control(func(fd uintptr) {
		cred, ce := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		process, pe := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		ok = ce == nil && pe == nil && int(cred.Uid) == uid && process == pid
	})
	return e == nil && ok
}
func openDevice() (int, string, error) {
	fd, e := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysControl)
	if e != nil {
		return -1, "", invalid
	}
	unix.CloseOnExec(fd)
	ctl := &unix.CtlInfo{}
	copy(ctl.Name[:], "com.apple.net.utun_control")
	if unix.IoctlCtlInfo(fd, ctl) != nil || unix.Connect(fd, &unix.SockaddrCtl{ID: ctl.Id}) != nil || unix.SetNonblock(fd, true) != nil {
		unix.Close(fd)
		return -1, "", invalid
	}
	name, e := unix.GetsockoptString(fd, sysControl, 2)
	if e != nil || !nameOK.MatchString(name) {
		unix.Close(fd)
		return -1, "", invalid
	}
	return fd, name, nil
}
func system(program string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	return cmd.Run()
}
func readByte(c *net.UnixConn, want byte) bool {
	var b [1]byte
	_, e := io.ReadFull(c, b[:])
	return e == nil && b[0] == want
}
func run() error {
	if os.Geteuid() != 0 || len(os.Args) != 4 || !idOK.MatchString(os.Args[1]) {
		return invalid
	}
	uid, e := strconv.Atoi(os.Args[2])
	if e != nil || uid <= 0 {
		return invalid
	}
	pid, e := strconv.Atoi(os.Args[3])
	if e != nil || pid <= 1 {
		return invalid
	}
	sock := "/private/tmp/cakenet-" + os.Args[1] + "/control"
	raw, e := net.DialTimeout("unix", sock, 5*time.Second)
	if e != nil {
		return invalid
	}
	defer raw.Close()
	c, ok := raw.(*net.UnixConn)
	raw.SetReadDeadline(time.Now().Add(10 * time.Second))
	if !ok || !readByte(c, 'H') || !owner(c, uid, pid) {
		return invalid
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	fd, name, e := openDevice()
	if e != nil {
		return invalid
	}
	defer unix.Close(fd)
	if system("/sbin/ifconfig", name, "inet", "198.18.254.1", "198.18.254.2", "netmask", "255.255.255.252", "mtu", "1400", "up") != nil {
		return invalid
	}
	// Routes tied to the device disappear on teardown. Bring down only our own
	// still-open utun. Never flush routes or delete by destination alone.
	defer system("/sbin/ifconfig", name, "down")
	if system("/sbin/ifconfig", name, "inet6", "fd43:616b:654e:6574::1", "prefixlen", "126", "alias") != nil {
		return invalid
	}
	c.SetDeadline(time.Now().Add(45 * time.Second))
	if n, _, e := c.WriteMsgUnix([]byte{'F'}, unix.UnixRights(fd), nil); e != nil || n != 1 {
		return invalid
	}
	if !readByte(c, 'A') {
		return invalid
	}
	for _, r := range [][2]string{{"-inet6", "::/1"}, {"-inet6", "8000::/1"}, {"-inet", "1.0.0.0/8"}, {"-inet", "2.0.0.0/7"}, {"-inet", "4.0.0.0/6"}, {"-inet", "8.0.0.0/5"}, {"-inet", "16.0.0.0/4"}, {"-inet", "32.0.0.0/3"}, {"-inet", "64.0.0.0/2"}, {"-inet", "128.0.0.0/1"}} {
		if system("/sbin/route", "-qn", "add", r[0], r[1], "-interface", name) != nil {
			return invalid
		}
	}
	release, e := installDNS()
	if e != nil {
		return invalid
	}
	defer release()
	if _, e = c.Write([]byte{'R'}); e != nil {
		return invalid
	}
	c.SetDeadline(time.Time{})
	// Only the owner can end the session. EOF also covers crashes and logout.
	if !readByte(c, 'S') {
		return invalid
	}
	return nil
}
func main() {
	if run() != nil {
		os.Exit(1)
	}
}
