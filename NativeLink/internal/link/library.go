package link

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/xtaci/smux"
)

// Old peers normally respond "refused" to an unknown request. Never add an
// unknown type to their list of services, which would drop the whole path.
var ErrLibraryUnsupported = errors.New("library receiver unavailable")

func (n *Node) ReceiveLibrary(handle Handler) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.server && n.library == nil {
		n.library = handle
	}
}
func (n *Node) offer(s *session, c *smux.Stream) {
	n.mu.Lock()
	receive := n.library
	if !n.server || receive == nil || n.ctx.Err() != nil || s != n.pick() || n.libraryActive {
		n.mu.Unlock()
		send(c, frame{Op: "refused"})
		return
	}
	n.libraryActive = true
	n.mu.Unlock()
	defer func() { n.mu.Lock(); n.libraryActive = false; n.mu.Unlock() }()
	if send(c, frame{Op: "ready"}) != nil || s.ctx.Err() != nil {
		return
	}
	c.SetDeadline(time.Time{})
	receive(s.ctx, c)
}

// OpenLibrary opens exactly one stream on the current authenticated session.
// No read-side export operation exists. There is no retry on reconnection.
func (n *Node) OpenLibrary(ctx context.Context) (net.Conn, error) {
	n.mu.Lock()
	s := n.pick()
	n.mu.Unlock()
	if n.server || s == nil || n.ctx.Err() != nil {
		return nil, Err
	}
	c, r, e := s.request(ctx, frame{Op: "library-1"})
	if e != nil {
		return nil, e
	}
	if r.Op != "ready" || r.ID != "" || len(r.Services) > 0 {
		c.Close()
		return nil, ErrLibraryUnsupported
	}
	return c, nil
}
