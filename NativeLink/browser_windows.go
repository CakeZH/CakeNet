package main

import (
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WPF creates one user-data directory and one browser process per site.
// No client may use the port before the trusted parent identifies that
// process by PID and creation time. The handle prevents PID reuse.
type webviewOwner struct {
	root   uint32
	handle windows.Handle
	until  time.Time
}

var siteWindows = struct {
	sync.Mutex
	owners map[string]webviewOwner
}{owners: map[string]webviewOwner{}}

func openWindow(id, _, _ string) error {
	siteWindows.Lock()
	defer siteWindows.Unlock()
	if _, exists := siteWindows.owners[id]; exists {
		return noPeer
	}
	siteWindows.owners[id] = webviewOwner{until: time.Now().Add(35 * time.Second)}
	return nil
}
func endWindow(id string) {
	siteWindows.Lock()
	defer siteWindows.Unlock()
	w := siteWindows.owners[id]
	delete(siteWindows.owners, id)
	if w.handle != 0 {
		windows.CloseHandle(w.handle)
	}
}
func (w webviewOwner) alive() bool {
	if w.handle == 0 {
		return !w.until.IsZero() && time.Now().Before(w.until)
	}
	status, e := windows.WaitForSingleObject(w.handle, 0)
	return e == nil && status == uint32(windows.WAIT_TIMEOUT)
}
func windowAlive(id string) bool {
	siteWindows.Lock()
	defer siteWindows.Unlock()
	return siteWindows.owners[id].alive()
}
func bindBrowser(id string, pid uint32, birth int64) bool {
	siteWindows.Lock()
	defer siteWindows.Unlock()
	w := siteWindows.owners[id]
	if pid == 0 || birth <= 0 || !w.alive() || w.handle != 0 {
		return false
	}
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if e != nil {
		return false
	}
	var created, exit, kernel, user windows.Filetime
	var session, own uint32
	buf := make([]uint16, 2048)
	size := uint32(len(buf))
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil ||
		int64(created.HighDateTime)<<32|int64(created.LowDateTime) != birth ||
		windows.ProcessIdToSessionId(pid, &session) != nil || windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &own) != nil || session != own ||
		windows.QueryFullProcessImageName(h, 0, &buf[0], &size) != nil ||
		!strings.EqualFold(filepath.Base(windows.UTF16ToString(buf[:size])), "msedgewebview2.exe") {
		windows.CloseHandle(h)
		return false
	}
	siteWindows.owners[id] = webviewOwner{root: pid, handle: h}
	return true
}
func browserClient(id string, c net.Conn) bool {
	src, dst := loopPort(c.RemoteAddr()), loopPort(c.LocalAddr())
	if src == 0 || dst == 0 {
		return false
	}
	rows, e := tcpRows()
	if e != nil {
		return false
	}
	pid := ownerTable(rows).connection(src, dst)
	if pid == 0 {
		return false
	}
	siteWindows.Lock()
	w := siteWindows.owners[id]
	siteWindows.Unlock()
	if w.handle == 0 {
		return false
	}
	if pid != w.root {
		snapshot, e := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if e != nil {
			return false
		}
		defer windows.CloseHandle(snapshot)
		var row windows.ProcessEntry32
		row.Size = uint32(unsafe.Sizeof(row))
		parent := map[uint32]uint32{}
		for e = windows.Process32First(snapshot, &row); e == nil; e = windows.Process32Next(snapshot, &row) {
			if strings.EqualFold(windows.UTF16ToString(row.ExeFile[:]), "msedgewebview2.exe") {
				parent[row.ProcessID] = row.ParentProcessID
			}
		}
		for depth := 0; pid != 0 && pid != w.root && depth < 4; depth++ {
			pid = parent[pid]
		}
	}
	siteWindows.Lock()
	defer siteWindows.Unlock()
	return pid == w.root && siteWindows.owners[id] == w && w.alive()
}
