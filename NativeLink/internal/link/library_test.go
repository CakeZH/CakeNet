package link

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestLibraryStreamIsNotAGrant(t *testing.T) {
	client, server := pair(t)
	_, err := server.Publish("web", "https://intranet.example.test", time.Minute, echo)
	if err != nil {
		t.Fatal(err)
	}
	wire(t, client, server)
	check := func() {
		c := transfer(t, client, "web")
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		v := make([]byte, 4)
		if _, e := c.Write([]byte("live")); e != nil {
			t.Fatal(e)
		}
		if _, e := io.ReadFull(c, v); e != nil || string(v) != "live" {
			t.Fatal("other stream interrupted")
		}
	}
	if _, e := client.OpenLibrary(t.Context()); !errors.Is(e, ErrLibraryUnsupported) {
		t.Fatal("peer without receiver")
	}
	check()
	if _, e := server.OpenLibrary(t.Context()); e == nil {
		t.Fatal("reverse request was allowed")
	}
	done := make(chan struct{})
	server.ReceiveLibrary(func(ctx context.Context, c net.Conn) { defer close(done); io.Copy(io.Discard, c) })
	active, e := client.OpenLibrary(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	defer active.Close()
	if _, e = client.OpenLibrary(t.Context()); e == nil {
		t.Fatal("concurrent offer")
	}
	check()
	if len(client.View().Remote) != 1 || len(server.View().Local) != 1 {
		t.Fatal("an offer was advertised as a service")
	}
	active.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stream stayed open after close")
	}
	check()
}
