package link

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Keep a stalled site in both directions. Other services must progress
// while either site is blocked and after only one of the two is revoked.
func TestStalledWebDoesNotBlockOtherStreams(t *testing.T) {
	x, y := pair(t)
	handler := func(ctx context.Context, c net.Conn) { <-ctx.Done() }
	ids := [2]string{}
	nodes := []*Node{x, y}
	for i, n := range nodes {
		id, e := n.Publish("web", fmt.Sprintf("https://waiting%d.test", i), time.Minute, handler)
		if e != nil {
			t.Fatal(e)
		}
		ids[i] = id
		for _, kind := range []string{"orca", "ssh"} {
			if _, e = n.Publish(kind, "", time.Minute, echo); e != nil {
				t.Fatal(e)
			}
		}
	}
	wire(t, x, y)
	var stalled [2][]net.Conn
	for i, n := range nodes {
		site, ok := n.Find("web")
		if !ok {
			t.Fatal("missing site")
		}
		for range 4 {
			c, e := n.Open(t.Context(), site)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { c.Close() })
			if _, e = c.Write([]byte("waiting")); e != nil {
				t.Fatal(e)
			}
			stalled[i] = append(stalled[i], c)
		}
	}
	round := func(label string) {
		t.Helper()
		t.Run(label, func(t *testing.T) {
			for i, n := range nodes {
				for j := range 6 {
					kind := []string{"orca", "ssh"}[j%2]
					t.Run(fmt.Sprintf("%d-%s-%d", i, kind, j), func(t *testing.T) {
						t.Parallel()
						transfer(t, n, kind)
					})
				}
			}
		})
	}
	round("waiting")
	for i, n := range nodes {
		if n.Active(ids[i]) != 4 {
			t.Fatal("expected four blocked streams")
		}
		n.Revoke(ids[i])
		for _, c := range stalled[1-i] {
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, e := c.Read(make([]byte, 1)); e != io.EOF {
				t.Fatal("stalled site did not close", e)
			}
		}
		round(fmt.Sprintf("revoked%d", i))
		if !x.Present("direct") || !y.Present("direct") {
			t.Fatal("unrelated disconnect")
		}
	}
}

func TestConcurrentStopAndReads(t *testing.T) {
	x, y := pair(t)
	id, e := x.Publish("web", "https://files.test", time.Minute, echo)
	if e != nil {
		t.Fatal(e)
	}
	disconnect := wire(t, x, y)
	item, ok := y.Find("web")
	if !ok {
		t.Fatal("missing service")
	}
	var wg sync.WaitGroup
	begin := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			<-begin
			for range 8 {
				x.Active(id)
				y.View()
				if c, e := y.Open(t.Context(), item); e == nil {
					c.SetDeadline(time.Now().Add(time.Second))
					c.Write([]byte("one"))
					c.Close()
				}
			}
		})
	}
	wg.Go(func() { <-begin; x.Revoke(id) })
	wg.Go(func() { <-begin; disconnect() })
	close(begin)
	wg.Wait()
	wait(t, func() bool { return !x.Present("direct") && !y.Present("direct") })
	if x.Active(id) != -1 || len(x.View().Local) != 0 {
		t.Fatal("reappearing service")
	}
}
