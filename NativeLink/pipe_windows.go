package main

import (
	"context"
	"io"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Only a local, non-impersonating, desktop-owned pipe may carry data. Neither
// its name nor the PID can be chosen by the connecting peer.
func desktopPipe(ctx context.Context, ticket string, parent uint32) (net.Conn, error) {
	if !pipeTicket.MatchString(ticket) || parent == 0 {
		return nil, noPeer
	}
	c, err := winio.DialPipeAccessImpLevel(ctx, `\\.\pipe\CakeNet-Ssh-`+ticket,
		windows.GENERIC_READ|windows.GENERIC_WRITE, winio.PipeImpLevelIdentification)
	if err != nil {
		return nil, noPeer
	}
	handle, ok := c.(interface{ Fd() uintptr })
	var pid uint32
	if !ok || windows.GetNamedPipeServerProcessId(windows.Handle(handle.Fd()), &pid) != nil || pid != parent || ctx.Err() != nil {
		c.Close()
		return nil, noPeer
	}
	return c, nil
}

// The first pipe is a lifetime signal independent of file transfers and
// the ordinary command queue. Closing either endpoint revokes the entry.
func sshPipe(ctx context.Context, ticket string, parent uint32, purpose byte) (net.Conn, error) {
	c, e := desktopPipe(ctx, ticket, parent)
	if e != nil {
		return nil, e
	}
	deadline, ok := ctx.Deadline()
	if !ok || c.SetDeadline(deadline) != nil {
		c.Close()
		return nil, noPeer
	}
	var reply [1]byte
	if _, e = c.Write([]byte{purpose}); e == nil {
		_, e = io.ReadFull(c, reply[:])
	}
	if e != nil || reply[0] != purpose || c.SetDeadline(time.Time{}) != nil || ctx.Err() != nil {
		c.Close()
		return nil, noPeer
	}
	return c, nil
}
