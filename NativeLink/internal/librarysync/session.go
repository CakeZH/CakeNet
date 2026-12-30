// Package librarysync carries a bounded, send-only Windows library snapshot on
// one existing authenticated stream. The local dashboard sees counts and state,
// never the packet. No data is requested from the desktop before acceptance.
package librarysync

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"
)

const (
	Lifetime   = 2 * time.Minute
	Processing = 90 * time.Second
	MaxBytes   = 32 << 20
)

type Info struct {
	Nodes  int `json:"nodes"`
	Groups int `json:"groups"`
	Feeds  int `json:"feeds"`
	Size   int `json:"size"`
}

func (i Info) Valid() bool {
	return i.Nodes >= 0 && i.Nodes <= 10000 && i.Groups >= 0 && i.Groups <= 120 && i.Feeds >= 0 && i.Feeds <= i.Groups &&
		i.Nodes+i.Groups > 0 && i.Size > 0 && i.Size <= MaxBytes && i.Size <= 1024+i.Nodes*(128<<10)+i.Groups*(64<<10)
}

type Stats struct {
	Added     int `json:"added"`
	NewGroups int `json:"newGroups"`
	NewFeeds  int `json:"newFeeds"`
}

func (s Stats) valid(i Info) bool {
	return s.Added >= 0 && s.Added <= i.Nodes && s.NewGroups >= 0 && s.NewGroups <= i.Groups && s.NewFeeds >= 0 && s.NewFeeds <= min(i.Feeds, s.NewGroups)
}

var (
	ErrBusy     = errors.New("library unavailable")
	ErrConflict = errors.New("incompatible local route")
	ErrSave     = errors.New("could not save library")
	ErrInput    = errors.New("incompatible library")
)

// The final callback checks that this very sender is still online just
// before the local transaction commits. The receiver owns the result.
type Importer interface {
	CanReceive() bool
	MergeWindows(context.Context, string, Info, []byte, func() bool) (Stats, error)
}
type Status struct {
	Info
	Stats
	ID      string `json:"id"`
	Phase   string `json:"phase"`
	Seconds int    `json:"seconds"`
}
type exchange struct {
	Status
	started time.Time
	inbound bool
	decide  chan bool
	ctx     context.Context
	stop    context.CancelFunc
}

func (x *exchange) left() time.Duration {
	return Lifetime - max(time.Since(x.started), time.Now().UTC().Sub(x.started.UTC()))
}

type Session struct {
	mu      sync.Mutex
	current *exchange
	last    *Status
	closed  bool
}

func (s *Session) begin(ctx context.Context, i Info, in bool) *exchange {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !i.Valid() || s.closed || s.current != nil || ctx.Err() != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, Lifetime+Processing+10*time.Second)
	x := &exchange{Status: Status{Info: i, ID: rand.Text(), Phase: "waiting"}, started: time.Now(), inbound: in, decide: make(chan bool, 1), ctx: ctx, stop: cancel}
	s.current = x
	s.last = nil
	return x
}
func (s *Session) Status() *Status {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		if s.last == nil {
			return nil
		}
		v := *s.last
		return &v
	}
	v := s.current.Status
	if v.Phase == "waiting" {
		v.Seconds = max(0, int((s.current.left()+time.Second-1)/time.Second))
	}
	return &v
}
func (s *Session) Decide(id string, accept bool) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.current
	if s.closed || x == nil || !x.inbound || id != x.ID || x.Phase != "waiting" || x.ctx.Err() != nil || x.left() <= 0 {
		return false
	}
	x.Phase = "receiving"
	if !accept {
		x.Phase = "declining"
	}
	x.decide <- accept
	return true
}
func (s *Session) Cancel(id string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.current
	if x == nil || x.inbound || id != x.ID || x.Phase != "waiting" {
		return false
	}
	x.Phase = "cancelled"
	x.stop()
	return true
}
func (s *Session) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.current != nil {
		s.current.stop()
	}
}
func (s *Session) sending(x *exchange) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x != s.current || x.Phase != "waiting" || x.ctx.Err() != nil || x.left() <= 0 {
		return false
	}
	x.Phase = "sending"
	return true
}
func (s *Session) finish(x *exchange, phase string, stats Stats) {
	x.stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	if x != s.current {
		return
	}
	if x.Phase == "cancelled" {
		phase = "cancelled"
	}
	if phase == "interrupted" && x.Phase == "waiting" && x.left() <= 0 {
		phase = "expired"
	}
	x.Phase = phase
	x.Stats = stats
	s.last = &x.Status
	s.current = nil
}
