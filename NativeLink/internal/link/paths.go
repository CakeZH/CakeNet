package link

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

type Dial func(context.Context) (net.Conn, error)
type Listen func(context.Context) (net.Listener, error)
type Paths struct {
	Direct   Dial
	Listen   Listen
	Fallback func(context.Context, *Node)
}
type Network struct {
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (r *Network) Stop() {
	if r != nil {
		r.cancel()
		r.wg.Wait()
	}
}
func (n *Node) Network(p Paths) *Network {
	ctx, stop := context.WithCancel(n.ctx)
	r := &Network{cancel: stop}
	run := func(delay time.Duration, work func() error) {
		r.wg.Go(func() {
			retry := 350 * time.Millisecond
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(delay):
				}
				start := time.Now()
				work()
				if time.Since(start) > 12*time.Second {
					retry = 350 * time.Millisecond
				}
				delay = retry + rand.N(retry/3)
				retry = min(retry*2, 12*time.Second)
			}
		})
	}
	if p.Direct != nil {
		run(0, func() error {
			c, e := p.Direct(ctx)
			if e != nil {
				return e
			}
			return n.Attach(ctx, c, "direct")
		})
	}
	if p.Listen != nil {
		run(0, func() error {
			ln, e := p.Listen(ctx)
			if e != nil {
				return e
			}
			defer ln.Close()
			stop := context.AfterFunc(ctx, func() { ln.Close() })
			defer stop()
			slots := make(chan struct{}, 6)
			for {
				c, e := ln.Accept()
				if e != nil {
					return e
				}
				select {
				case slots <- struct{}{}:
					r.wg.Go(func() { defer func() { <-slots }(); n.Attach(ctx, c, "direct") })
				default:
					c.Close()
				}
			}
		})
	}
	if p.Fallback != nil {
		r.wg.Go(func() { p.Fallback(ctx, n) })
	}
	return r
}
