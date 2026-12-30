package librarysync

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"cakenet.local/link/internal/link"
)

// A stream is consumed exactly once. First send only four unsigned counts.
// A = accepted, V = validated, C = permission to commit, K = saved + totals.
// Other replies are terminal. No remote strings reach an error or a UI.
func send(w io.Writer, b []byte) bool {
	n, e := w.Write(b)
	return e == nil && n == len(b)
}
func read(r io.Reader, b []byte) bool { _, e := io.ReadFull(r, b); return e == nil }
func signal(w io.Writer, b byte) bool { return send(w, []byte{b}) }
func recv(r io.Reader) byte {
	var b [1]byte
	if !read(r, b[:]) {
		return 0
	}
	return b[0]
}
func counts(nums ...int) []byte {
	var raw []byte
	for _, n := range nums {
		raw = binary.BigEndian.AppendUint32(raw, uint32(n))
	}
	return raw
}
func number(b []byte) int { return int(binary.BigEndian.Uint32(b)) }
func outcome(reply byte) string {
	switch reply {
	case 'D':
		return "declined"
	case 'T':
		return "expired"
	case 'B':
		return "busy"
	case 'I':
		return "invalid"
	case 'F':
		return "conflict"
	case 'E':
		return "failed"
	}
	return "interrupted"
}

// source opens only the owner's dedicated local pipe, never a peer-supplied
// destination. Its lease is released on *every* completion path.
func (s *Session) Send(ctx context.Context, i Info, open, source link.Dial, release func()) bool {
	x := s.begin(ctx, i, false)
	if x == nil {
		return false
	}
	go func() {
		defer release()
		phase, stats := s.send(x, open, source)
		s.finish(x, phase, stats)
	}()
	return true
}
func (s *Session) send(x *exchange, open, source link.Dial) (string, Stats) {
	var empty Stats
	c, e := open(x.ctx)
	if errors.Is(e, link.ErrLibraryUnsupported) {
		return "unsupported", empty
	}
	if e != nil {
		return "interrupted", empty
	}
	defer c.Close()
	stop := context.AfterFunc(x.ctx, func() { c.Close() })
	defer stop()
	i := x.Info
	if c.SetDeadline(time.Now().Add(x.left()+2*time.Second)) != nil || !send(c, counts(i.Nodes, i.Groups, i.Feeds, i.Size)) {
		return "interrupted", empty
	}
	reply := recv(c)
	if reply != 'A' {
		return outcome(reply), empty
	}
	if !s.sending(x) {
		return "interrupted", empty
	}
	deadline := time.Now().Add(Processing)
	if c.SetDeadline(deadline) != nil {
		return "interrupted", empty
	}
	p, e := source(x.ctx)
	if e != nil {
		return "interrupted", empty
	}
	defer p.Close()
	stopPipe := context.AfterFunc(x.ctx, func() { p.Close() })
	defer stopPipe()
	if p.SetDeadline(deadline) != nil {
		return "interrupted", empty
	}
	buf := make([]byte, 32<<10)
	defer clear(buf)
	for left := i.Size; left > 0; {
		part := buf[:min(left, len(buf))]
		if x.ctx.Err() != nil || !read(p, part) || !send(c, part) {
			return "interrupted", empty
		}
		left -= len(part)
	}
	if reply = recv(c); reply != 'V' {
		return outcome(reply), empty
	}
	if x.ctx.Err() != nil || !signal(c, 'C') {
		return "interrupted", empty
	}
	// Lost acknowledgement is not proof that the Mac did not save it.
	if reply = recv(c); reply != 'K' {
		if reply == 'E' || reply == 'B' {
			return outcome(reply), empty
		}
		return "unconfirmed", empty
	}
	var b [12]byte
	if !read(c, b[:]) {
		return "unconfirmed", empty
	}
	stats := Stats{number(b[:]), number(b[4:]), number(b[8:])}
	if !stats.valid(i) {
		return "unconfirmed", empty
	}
	return "done", stats
}

// Watch EOF while waiting for the local click. Any payload arriving before
// acceptance is a protocol error. A cancelled stream never becomes a new offer.
func await(x *exchange, c net.Conn) byte {
	var b [1]byte
	for {
		if x.ctx.Err() != nil {
			return 0
		}
		if x.left() <= 0 {
			return 'T'
		}
		select {
		case yes := <-x.decide:
			if yes {
				return 'A'
			}
			return 'D'
		default:
		}
		if c.SetReadDeadline(time.Now().Add(min(250*time.Millisecond, x.left()))) != nil {
			return 0
		}
		n, e := c.Read(b[:])
		timeout, ok := e.(net.Error)
		if n != 0 || !ok || !timeout.Timeout() {
			return 0
		}
	}
}
func (s *Session) Handler(peer string, store Importer) link.Handler {
	return func(ctx context.Context, c net.Conn) {
		var b [16]byte
		if c.SetDeadline(time.Now().Add(6*time.Second)) != nil || !read(c, b[:]) {
			return
		}
		i := Info{number(b[:]), number(b[4:]), number(b[8:]), number(b[12:])}
		if !i.Valid() {
			signal(c, 'I')
			return
		}
		if store == nil || !store.CanReceive() {
			signal(c, 'B')
			return
		}
		x := s.begin(ctx, i, true)
		if x == nil {
			signal(c, 'B')
			return
		}
		phase, stats := s.receive(x, c, peer, store)
		s.finish(x, phase, stats)
	}
}
func (s *Session) receive(x *exchange, c net.Conn, peer string, store Importer) (string, Stats) {
	var empty Stats
	stop := context.AfterFunc(x.ctx, func() { c.Close() })
	defer stop()
	decision := await(x, c)
	if decision == 0 || x.ctx.Err() != nil {
		return "interrupted", empty
	}
	ctx, cancel := context.WithTimeout(x.ctx, Processing)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if c.SetDeadline(deadline) != nil {
		return "interrupted", empty
	}
	if decision == 'A' && !store.CanReceive() {
		decision = 'B'
	}
	if !signal(c, decision) {
		return "interrupted", empty
	}
	if decision != 'A' {
		return outcome(decision), empty
	}
	packet := make([]byte, x.Size)
	defer clear(packet)
	if !read(c, packet) || ctx.Err() != nil {
		return "interrupted", empty
	}
	permit := func() bool {
		return ctx.Err() == nil && signal(c, 'V') && recv(c) == 'C' && ctx.Err() == nil
	}
	stats, e := store.MergeWindows(ctx, peer, x.Info, packet, permit)
	if e != nil {
		reply := byte('I')
		switch {
		case errors.Is(e, ErrBusy):
			reply = 'B'
		case errors.Is(e, ErrConflict):
			reply = 'F'
		case errors.Is(e, ErrSave):
			reply = 'E'
		case errors.Is(e, context.Canceled), errors.Is(e, context.DeadlineExceeded):
			return "interrupted", empty
		}
		signal(c, reply)
		return outcome(reply), empty
	}
	send(c, append([]byte{'K'}, counts(stats.Added, stats.NewGroups, stats.NewFeeds)...))
	return "done", stats
}
