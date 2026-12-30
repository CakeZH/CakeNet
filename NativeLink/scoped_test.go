package main

import (
	"slices"
	"testing"
	"time"
)

func TestMacResolverScope(t *testing.T) {
	const fixture = `DNS configuration

resolver #1
  nameserver[0] : 10.20.21.1
  if_index : 22 (utun3)
  flags : Supplemental, Request A records
resolver #2
  domain : local
  options : mdns
  nameserver[0] : 10.99.1.1
  if_index : 8 (en0)
resolver #3
  nameserver[0] : 10.0.10.1

DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 192.168.8.1
  nameserver[1] : 192.168.8.2
  nameserver[2] : 8.8.8.8
  nameserver[3] : ::1
  if_index : 8 (en0)
  flags : Scoped, Request A records
resolver #2
  nameserver[0] : 172.20.30.1
  if_index : 9 (en1)
resolver #3
  nameserver[0] : 192.168.8.1
  if_index : 8 (en0)`
	if !slices.Equal(resolverIPs(fixture, "en0"), []string{"192.168.8.1", "192.168.8.2"}) ||
		!slices.Equal(resolverIPs(fixture, "en1"), []string{"172.20.30.1"}) ||
		len(resolverIPs(fixture, "en2")) != 0 || len(resolverIPs("", "en0")) != 0 || len(resolverIPs(fixture, "")) != 6 {
		t.Fatal("resolver scope")
	}
}

func TestSiteConsentBoundToRoute(t *testing.T) {
	path := networkPath{"192.168.10.3", "en0", "192.168.10.1", "192.168.10.2", ""}
	const origin = "https://docs.test"
	var a pathApproval
	prepare := func() { a.ask("dns", origin, path) }
	prepare()
	if !a.take("dns", origin, path) || a.take("dns", origin, path) {
		t.Fatal("must confirm exactly once")
	}
	prepare()
	if a.take("share", origin, path) {
		t.Fatal("name consent permitted sharing")
	}
	prepare()
	if a.take("dns", "https://other.test", path) {
		t.Fatal("different name")
	}
	for _, change := range []func(*networkPath){
		func(p *networkPath) { p.source = "192.168.10.4" },
		func(p *networkPath) { p.iface = "en1" },
		func(p *networkPath) { p.gateway = "192.168.10.5" },
		func(p *networkPath) { p.target = "192.168.10.6" },
		func(p *networkPath) { p.next = "192.168.10.1" },
	} {
		p := path
		change(&p)
		for _, op := range []string{"dns", "share"} {
			a.ask(op, origin, path)
			if a.take(op, origin, p) || a.take(op, origin, path) {
				t.Fatal("reused consent after a route change")
			}
		}
	}
	prepare()
	a.until = time.Now().UTC().Add(-time.Second)
	if a.take("dns", origin, path) {
		t.Fatal("stale consent")
	}
	m := service{approval: a}
	m.approval.ask("share", origin, path)
	m.disconnect()
	if m.approval.take("share", origin, path) {
		t.Fatal("stale consent after disconnect")
	}
}
