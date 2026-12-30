package link

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestRelaySelectionContinuity(t *testing.T) {
	x, y := pair(t)
	if _, err := y.Publish("web", "https://mock.example.test", time.Minute, echo); err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	go x.Attach(t.Context(), left, "zrok")
	go y.Attach(t.Context(), right, "zrok")
	wait(t, func() bool { return x.View().Route == "zrok" && y.View().Route == "zrok" })
	prior := transfer(t, x, "web")
	stop := wire(t, x, y)
	if x.View().Route != "direct" {
		t.Fatal("lost preference")
	}
	transfer(t, x, "web").Close()
	if _, err := prior.Write([]byte("x")); err != nil {
		t.Fatal("existing stream interrupted")
	}
	var b [1]byte
	if _, err := prior.Read(b[:]); err != nil || b[0] != 'x' {
		t.Fatal("existing echo")
	}
	stop()
	wait(t, func() bool { return x.View().Route == "zrok" && y.View().Route == "zrok" })
	transfer(t, x, "web").Close()
}
func TestRelayRefusesWrongPeer(t *testing.T) {
	x, _ := pair(t)
	_, y := pair(t)
	l, r := net.Pipe()
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	done := make(chan error, 2)
	go func() { done <- x.Attach(ctx, l, "zrok") }()
	go func() { done <- y.Attach(ctx, r, "zrok") }()
	if <-done == nil || <-done == nil || x.Present("zrok") || y.Present("zrok") {
		t.Fatal("unpaired connection")
	}
}
