package macproxy

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolverRequirements(t *testing.T) {
	first := "DNS configuration\nresolver #1\n  nameserver[0] : " + dnsServer + "\n"
	if !firstResolverOK(first+"resolver #2\n domain : local\n") || !firstResolverOK(first+"resolver #2\n  nameserver[0] : 192.168.0.1\n") {
		t.Fatal("rejects session DNS")
	}
	for _, v := range []string{"", first + "  nameserver[1] : 192.168.0.1\n", "resolver #1\n nameserver[0] : 10.0.0.1\n" + first, first + "  domain : internal.test\n"} {
		if firstResolverOK(v) {
			t.Fatal("accepted conflicting resolver")
		}
	}
	if !systemProxy("") || !systemProxy("<dictionary> {\n HTTPSEnable : 1\n}") || systemProxy("<dictionary> {\n HTTPSEnable : 0\n}") {
		t.Fatal("proxy detection")
	}
}
func TestSessionGuard(t *testing.T) {
	for _, issue := range []string{"kernel", "routes", "dns", "agent", "stop"} {
		t.Run(issue, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			ticks := make(chan time.Time, 3)
			gone := make(chan struct{})
			states := make(chan string, 4)
			var fail, paused atomic.Bool
			m := monitor{alive: func() bool { return !fail.Load() || issue != "kernel" }, safe: func() bool { return !fail.Load() || issue != "routes" }, check: func(context.Context) bool { return !fail.Load() || issue != "dns" }, pause: func() { paused.Store(true) }, ticks: ticks, gone: gone}
			returned := make(chan string, 1)
			go func() { returned <- m.watch(ctx, func(state, status string) { states <- state }) }()
			expect := func(s string) {
				select {
				case got := <-states:
					if got != s {
						t.Fatal(got)
					}
				case <-ctx.Done():
					t.Fatal("timeout")
				}
			}
			expect("on")
			fail.Store(true)
			switch issue {
			case "stop":
				cancel()
			case "agent":
				close(gone)
			default:
				ticks <- time.Now()
				ticks <- time.Now()
				expect("paused")
				if !paused.Load() {
					t.Fatal("did not pause traffic")
				}
				select {
				case <-returned:
					t.Fatal("returned to physical while paused")
				default:
				}
				cancel()
			}
			select {
			case msg := <-returned:
				if strings.Contains(msg, "失效") != (issue == "agent") {
					t.Fatal(msg)
				}
			case <-time.After(time.Second):
				t.Fatal("failed to stop")
			}
		})
	}
}

func TestStagedUplinkAndScopedServices(t *testing.T) {
	routes := map[string]string{}
	lookup := func(ip string) string {
		if v, ok := routes[ip]; ok {
			return v
		}
		return "en0"
	}
	if !preflightRoutes("en0", "", lookup) {
		t.Fatal("unmodified uplink rejected")
	}
	routes[dnsServer] = "utun14"
	if preflightRoutes("en0", "", lookup) || preflightRoutes("en0", "utun3", lookup) {
		t.Fatal("foreign gateway was accepted")
	}
	if !preflightRoutes("en0", "utun14", lookup) {
		t.Fatal("the app mistook its own newly staged gateway for another tunnel")
	}
	for _, ip := range []string{"1.1.1.1", "223.5.5.5", "198.19.1.1"} {
		routes[ip] = "utun14"
		if preflightRoutes("en0", "utun14", lookup) {
			t.Fatal("route interference")
		}
		delete(routes, ip)
	}
	if DeviceScope("en0", "utun14", 4) {
		t.Fatal("off session granted")
	}
	permittedDevice.Store(&devicePath{"en0", "utun14", 4})
	defer permittedDevice.Store(nil)
	if !DeviceScope("en0", "utun14", 4) || DeviceScope("en1", "utun14", 4) || DeviceScope("en0", "utun12", 4) || DeviceScope("en0", "utun14", 8) {
		t.Fatal("device scope")
	}
}
