//go:build relaycheck

package relay

import (
	"bufio"
	"cakenet.local/link/internal/link"
	"os"
	"testing"
	"time"
)

// Opt-in only. No disk credentials, real device identities or application data.
func TestTemporaryRelay(t *testing.T) {
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	key := Token(line)
	if key == "" {
		t.Fatal("invalid-input")
	}
	a, b, label := newPair(t)
	x := New(key, label, false, "", func(string) error { return nil })
	y := New(key, label, true, "", func(string) error { return nil })
	for _, n := range []*link.Node{a, b} {
		if _, err := n.Publish("web", "https://mock.example.test", 5*time.Minute, loopback); err != nil {
			t.Fatal("publish")
		}
	}
	left, right := a.Network(link.Paths{Fallback: x.Run}), b.Network(link.Paths{Fallback: y.Run})
	defer func() {
		left.Stop()
		right.Stop()
		if x.Pending() != "" || y.Pending() != "" {
			t.Error("cleanup-pending")
		} else {
			t.Log("cleanup-complete")
		}
	}()
	for i := 0; i < 95; i++ {
		if i%5 == 0 {
			t.Log("phases", x.Status(), y.Status())
		}
		if a.Present("zrok") && b.Present("zrok") {
			checkEcho(t, a)
			checkEcho(t, b)
			t.Log("both-directions-ok")
			time.Sleep(8 * time.Second)
			checkEcho(t, a)
			checkEcho(t, b)
			t.Log("still-connected")
			return
		}
		if x.Status() == "account" || y.Status() == "account" || x.Status() == "retry" || y.Status() == "retry" {
			t.Fatal("stopped", x.Status(), y.Status())
		}
		time.Sleep(time.Second)
	}
	t.Fatal("timed-out")
}
