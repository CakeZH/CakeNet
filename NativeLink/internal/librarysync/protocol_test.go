package librarysync

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type importer struct {
	ready    bool
	writes   atomic.Int32
	expected []byte
}

func (i *importer) CanReceive() bool { return i.ready }
func (i *importer) MergeWindows(ctx context.Context, peer string, info Info, b []byte, permit func() bool) (Stats, error) {
	if !bytes.Equal(b, i.expected) || peer != "paired" {
		return Stats{}, ErrInput
	}
	if !permit() {
		return Stats{}, context.Canceled
	}
	i.writes.Add(1)
	return Stats{Added: 1}, nil
}
func awaitPhase(t *testing.T, s *Session, phase string) *Status {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if p := s.Status(); p != nil && p.Phase == phase {
			return p
		}
		time.Sleep(4 * time.Millisecond)
	}
	t.Fatalf("expected %s, got %+v", phase, s.Status())
	return nil
}

func TestConfirmBeforeOpeningPrivateSource(t *testing.T) {
	for _, op := range []string{"approve", "refuse", "cancel", "expire", "busy", "close", "truncate"} {
		t.Run(op, func(t *testing.T) {
			tx, rx := new(Session), new(Session)
			defer tx.Close()
			defer rx.Close()
			packet := bytes.Repeat([]byte("fixture-"), 120000)
			store := &importer{ready: op != "busy", expected: packet}
			ctx, stop := context.WithTimeout(t.Context(), 6*time.Second)
			defer stop()
			var starts atomic.Int32
			open := func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() { defer b.Close(); rx.Handler("paired", store)(ctx, b) }()
				return a, nil
			}
			source := func(context.Context) (net.Conn, error) {
				starts.Add(1)
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					if op == "truncate" {
						b.Write(packet[:len(packet)-1])
						return
					}
					b.Write(packet)
				}()
				return a, nil
			}
			meta := Info{Nodes: 7, Groups: 1, Feeds: 1, Size: len(packet)}
			released := make(chan struct{})
			if !tx.Send(ctx, meta, open, source, func() { close(released) }) {
				t.Fatal("send")
			}
			if op == "busy" {
				awaitPhase(t, tx, "busy")
				if starts.Load() != 0 || rx.Status() != nil {
					t.Fatal("busy receiver got bytes")
				}
				return
			}
			state := awaitPhase(t, rx, "waiting")
			if tx.Send(ctx, meta, open, source, func() {}) || starts.Load() != 0 || store.writes.Load() != 0 {
				t.Fatal("early read or duplicate offer")
			}
			sender := tx.Status()
			if rx.Decide(sender.ID, true) || rx.Cancel(state.ID) || tx.Decide(sender.ID, true) || tx.Cancel(state.ID) {
				t.Fatal("wrong direction or wrong ID")
			}
			want, reads, saves := "done", int32(0), int32(0)
			switch op {
			case "approve", "refuse", "truncate":
				if !rx.Decide(state.ID, op != "refuse") || rx.Decide(state.ID, true) {
					t.Fatal("one-use approval")
				}
				if op == "refuse" {
					want = "declined"
				} else if op == "truncate" {
					want = "interrupted"
					reads = 1
				} else {
					reads = 1
					saves = 1
				}
			case "cancel":
				if !tx.Cancel(sender.ID) {
					t.Fatal("cancel")
				}
				want = "cancelled"
			case "expire":
				rx.mu.Lock()
				// Keep the exchange immutable in production. For this test expire
				// the context instead of waiting two minutes.
				rx.current.stop()
				rx.mu.Unlock()
				want = "interrupted"
			case "close":
				rx.Close()
				want = "interrupted"
			}
			select {
			case <-released:
			case <-ctx.Done():
				t.Fatal("offer not revoked")
			}
			awaitPhase(t, tx, want)
			if want == "cancelled" {
				want = "interrupted"
			}
			awaitPhase(t, rx, want)
			if starts.Load() != reads || store.writes.Load() != saves || rx.Decide(state.ID, true) {
				t.Fatal("unexpected data delivery or repeated acceptance")
			}
		})
	}
}
func TestExpiryAndLimits(t *testing.T) {
	for _, bad := range []Info{{}, {Nodes: -1, Size: 20}, {Nodes: 10001, Size: 20}, {Groups: 121, Size: 100}, {Groups: 1, Feeds: 2, Size: 100}, {Nodes: 2, Size: MaxBytes}, {Nodes: 500, Size: MaxBytes + 1}} {
		if bad.Valid() {
			t.Fatal("bad metadata accepted")
		}
	}
	s := new(Session)
	defer s.Close()
	x := s.begin(t.Context(), Info{Nodes: 1, Size: 50}, true)
	x.started = time.Now().Add(-Lifetime - time.Second)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if s.Decide(x.ID, true) || s.Status().Seconds != 0 || await(x, a) != 'T' {
		t.Fatal("expired request was accepted")
	}
	s.finish(x, "expired", Stats{})
	next := s.begin(t.Context(), Info{Groups: 1, Feeds: 1, Size: 80}, true)
	if next == nil || next.ID == x.ID || s.Decide(x.ID, true) {
		t.Fatal("old ID approved a new request")
	}
}
func TestNoCommitWithoutLiveSender(t *testing.T) {
	for _, stage := range []string{"early", "disconnect", "no-commit", "bad-commit"} {
		t.Run(stage, func(t *testing.T) {
			rx := new(Session)
			defer rx.Close()
			store := &importer{ready: true, expected: []byte("payload")}
			a, b := net.Pipe()
			defer a.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			go func() { defer b.Close(); rx.Handler("paired", store)(ctx, b) }()
			a.SetDeadline(time.Now().Add(4 * time.Second))
			if !send(a, counts(1, 0, 0, len(store.expected))) {
				t.Fatal("header")
			}
			st := awaitPhase(t, rx, "waiting")
			switch stage {
			case "early":
				signal(a, 'x')
			case "disconnect":
				a.Close()
			default:
				if !rx.Decide(st.ID, true) || recv(a) != 'A' || !send(a, store.expected) || recv(a) != 'V' {
					t.Fatal("staging")
				}
				if stage == "bad-commit" {
					signal(a, '?')
				}
				a.Close()
			}
			awaitPhase(t, rx, "interrupted")
			if store.writes.Load() != 0 {
				t.Fatal("recorded a partial write")
			}
		})
	}
}
func TestMissingOrInvalidReceipt(t *testing.T) {
	for _, stage := range []string{"no-ack", "bad-totals"} {
		t.Run(stage, func(t *testing.T) {
			tx := new(Session)
			defer tx.Close()
			open := func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					if !read(b, make([]byte, 16)) || !signal(b, 'A') {
						return
					}
					io.CopyN(io.Discard, b, 1)
					if !signal(b, 'V') || recv(b) != 'C' {
						return
					}
					if stage == "bad-totals" {
						send(b, append([]byte{'K'}, counts(2, 0, 0)...))
					}
				}()
				return a, nil
			}
			src := func(context.Context) (net.Conn, error) {
				a, b := net.Pipe()
				go func() { defer b.Close(); b.Write([]byte{'x'}) }()
				return a, nil
			}
			if !tx.Send(t.Context(), Info{Nodes: 1, Size: 1}, open, src, func() {}) {
				t.Fatal("start")
			}
			awaitPhase(t, tx, "unconfirmed")
		})
	}
}
