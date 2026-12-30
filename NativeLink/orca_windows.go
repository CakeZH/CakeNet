//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getTCPRows = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

// TCP_TABLE_OWNER_PID_ALL, AF_INET. Owner checks include both ends of the
// connection. We never trust a client on the strength of localhost alone.
func tcpRows() ([]byte, error) {
	size := uint32(8192)
	for i := 0; i < 4; i++ {
		if size < 4 || size > 32*1024*1024 {
			return nil, errOrca
		}
		data := make([]byte, size)
		code, _, _ := getTCPRows.Call(uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, 5, 0)
		runtime.KeepAlive(data)
		if code == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			// SSH and browser traffic can add rows between the size query
			// and the snapshot. Allow growth without relaxing PID checks.
			if size <= 32*1024*1024-4096 {
				size += 4096
			}
			continue
		}
		if code != 0 {
			return nil, errOrca
		}
		n := int(binary.LittleEndian.Uint32(data[:4]))
		if n < 0 || n > (len(data)-4)/24 {
			return nil, errOrca
		}
		return data[4 : 4+24*n], nil
	}
	return nil, errOrca
}

type ownerTable []byte

func (table ownerTable) listener(port uint16) (pid uint32, network bool) {
	for len(table) >= 24 {
		b := table[:24]
		table = table[24:]
		if binary.LittleEndian.Uint32(b[:4]) != 2 || binary.BigEndian.Uint16(b[8:10]) != port {
			continue
		}
		addr := binary.LittleEndian.Uint32(b[4:8])
		if addr != 0 && addr != 0x0100007f {
			continue
		}
		// Multiple sockets eligible for the same loopback endpoint are ambiguous.
		if pid != 0 {
			return 0, false
		}
		pid = binary.LittleEndian.Uint32(b[20:])
		if pid == 0 {
			return 0, false
		}
		network = addr == 0
	}
	return
}
func (table ownerTable) connection(local, remote uint16) uint32 {
	var pid uint32
	for len(table) >= 24 {
		b := table[:24]
		table = table[24:]
		if binary.LittleEndian.Uint32(b[:4]) != 5 || binary.LittleEndian.Uint32(b[4:8]) != 0x0100007f ||
			binary.LittleEndian.Uint32(b[12:16]) != 0x0100007f || binary.BigEndian.Uint16(b[8:10]) != local ||
			binary.BigEndian.Uint16(b[16:18]) != remote {
			continue
		}
		if pid != 0 {
			return 0
		}
		pid = binary.LittleEndian.Uint32(b[20:])
	}
	return pid
}

type windowsOrca struct {
	process windows.Handle
	pid     uint32
}

// The desktop verifies the Authenticode signer and product before sending
// this process identity. Pin a process handle for the lifetime of the link.
func pinOrca(pid uint32, birth int64) (*windowsOrca, error) {
	if pid == 0 || birth <= 0 {
		return nil, errOrca
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return nil, errOrca
	}
	app := &windowsOrca{h, pid}
	var created, exit, kernel, user windows.Filetime
	var session, own uint32
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil ||
		int64(created.HighDateTime)<<32|int64(created.LowDateTime) != birth ||
		windows.ProcessIdToSessionId(pid, &session) != nil || windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &own) != nil || session != own ||
		windows.QueryFullProcessImageName(h, 0, &buf[0], &size) != nil ||
		!strings.EqualFold(filepath.Base(windows.UTF16ToString(buf[:size])), "Orca.exe") || !app.alive() {
		app.close()
		return nil, errOrca
	}
	return app, nil
}
func (w *windowsOrca) alive() bool {
	status, err := windows.WaitForSingleObject(w.process, 0)
	return err == nil && status == uint32(windows.WAIT_TIMEOUT)
}
func (w *windowsOrca) close() { windows.CloseHandle(w.process) }
func (w *windowsOrca) listener() (bool, bool) {
	rows, err := tcpRows()
	if err != nil || !w.alive() {
		return false, false
	}
	pid, shared := ownerTable(rows).listener(orcaPort)
	return pid == w.pid, pid == w.pid && shared
}
func loopPort(addr net.Addr) uint16 {
	a, ok := addr.(*net.TCPAddr)
	if !ok || a.AddrPort().Addr().Unmap() != netip.MustParseAddr("127.0.0.1") {
		return 0
	}
	return a.AddrPort().Port()
}
func (w *windowsOrca) owns(local, remote uint16) bool {
	if local == 0 || remote == 0 {
		return false
	}
	rows, err := tcpRows()
	return err == nil && ownerTable(rows).connection(local, remote) == w.pid && w.alive()
}
func (w *windowsOrca) isClient(c net.Conn) bool {
	return loopPort(c.LocalAddr()) == localOrcaPort && w.owns(loopPort(c.RemoteAddr()), localOrcaPort)
}
func (w *windowsOrca) dial(ctx context.Context) (net.Conn, error) {
	// Never turn a "This computer" pairing into remote access. The local
	// application must have opted in to its own network listener separately.
	if _, enabled := w.listener(); !enabled {
		return nil, errOrca
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	c, err := dialer.DialContext(ctx, "tcp4", orcaBackend)
	if err != nil {
		return nil, err
	}
	if loopPort(c.RemoteAddr()) != orcaPort || !w.owns(orcaPort, loopPort(c.LocalAddr())) {
		c.Close()
		return nil, errOrca
	}
	return c, nil
}
