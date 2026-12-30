package main

import (
	"cakenet.local/link/internal/trust"
	"slices"
	"strings"
	"time"
)

// The DNS configuration can mix scoped Wi-Fi, VPN and multicast resolvers.
// Only an address explicitly belonging to the selected physical interface
// may receive the name. All private resolver addresses are forbidden as sites.
func resolverIPs(report, iface string) []string {
	var out []string
	for _, part := range strings.Split(report, "resolver #")[1:] {
		valid, scoped, domain := false, false, false
		var addrs []string
		for _, row := range strings.Split(part, "\n") {
			key, value, ok := strings.Cut(row, ":")
			if !ok {
				continue
			}
			key = strings.TrimSpace(key)
			value = strings.TrimSpace(value)
			switch {
			case key == "if_index":
				scoped = true
				fields := strings.Fields(value)
				valid = len(fields) == 2 && fields[1] == "("+iface+")"
			case key == "domain" || key == "options" || key == "service_identifier":
				domain = true
			case strings.HasPrefix(key, "nameserver["):
				if trust.PrivateIP(value) {
					addrs = append(addrs, value)
				}
			}
		}
		if iface != "" && (!valid || !scoped || domain) {
			continue
		}
		for _, ip := range addrs {
			if !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
	}
	return out
}

type networkPath struct{ source, iface, gateway, target, next string }

// Both approval dialogs address one specific route. Re-read it when the user
// confirms, so a change of Wi-Fi, source address or gateway requires review.
type pathApproval struct {
	op, origin string
	route      networkPath
	until      time.Time
}

func (a *pathApproval) ask(op, origin string, route networkPath) {
	*a = pathApproval{op, origin, route, time.Now().UTC().Add(90 * time.Second)}
}
func (a *pathApproval) take(op, origin string, route networkPath) bool {
	v := *a
	*a = pathApproval{}
	return op != "" && origin != "" && route.target != "" && v.op == op && v.origin == origin && v.route == route && time.Now().UTC().Before(v.until)
}
