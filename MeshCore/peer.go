package main

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
)

var noPeer = errors.New("unavailable")
var privateRange = netip.MustParsePrefix("100.64.0.0/10")
var idPattern = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")
var loginPattern = regexp.MustCompile("^https://login[.]tailscale[.]com/a/[A-Za-z0-9_-]{1,160}/?$")

func privateIP(p *ipnstate.PeerStatus) netip.Addr {
	var ip netip.Addr
	if p == nil {
		return ip
	}
	for _, candidate := range p.TailscaleIPs {
		if !privateRange.Contains(candidate) || candidate.String() == "100.100.100.100" {
			continue
		}
		if ip.IsValid() {
			return netip.Addr{}
		}
		ip = candidate
	}
	return ip
}
func personal(p *ipnstate.PeerStatus) bool {
	return p != nil && p.UserID > 0 && !p.IsTagged() && p.AltSharerUserID == 0 && !p.ShareeNode &&
		idPattern.MatchString(string(p.ID)) && privateIP(p).IsValid()
}
func live(p *ipnstate.PeerStatus) bool {
	return personal(p) && p.Online && !p.Expired && (p.KeyExpiry == nil || p.KeyExpiry.IsZero() || p.KeyExpiry.After(time.Now()))
}
func trusted(s *ipnstate.Status, p *ipnstate.PeerStatus) bool {
	return personal(s.Self) && personal(p) && p.UserID == s.Self.UserID && p.InNetworkMap &&
		p.ID != s.Self.ID && privateIP(p) != privateIP(s.Self)
}
func project(p *ipnstate.PeerStatus) map[string]any {
	return map[string]any{"ID": p.ID, "HostName": p.HostName, "OS": p.OS, "TailscaleIPs": []string{privateIP(p).String()},
		"UserID": p.UserID, "Online": live(p), "InNetworkMap": p.InNetworkMap,
		"TaildropTarget": p.TaildropTarget, "NoFileSharingReason": ifReason(p.NoFileSharingReason)}
}
func ifReason(reason string) string {
	if reason != "" {
		return "disabled"
	}
	return ""
}
func statusView(s *ipnstate.Status) result {
	body := result{"ok": true, "BackendState": s.BackendState, "canLogin": loginPattern.MatchString(s.AuthURL)}
	if s.BackendState == "NeedsLogin" && s.AuthURL != "" && !loginPattern.MatchString(s.AuthURL) {
		body["authBlocked"] = true
	}
	if len(s.Health) > 0 {
		body["Health"] = []string{"warning"}
	}
	if s.BackendState != "Running" || !personal(s.Self) {
		return body
	}
	body["Self"] = project(s.Self)
	peers := map[string]any{}
	for _, p := range s.Peer {
		if !trusted(s, p) {
			continue
		}
		peers[strconv.Itoa(len(peers))] = project(p)
	}
	body["Peer"] = peers
	return body
}
func verify(s *ipnstate.Status, q request, drop bool) (*ipnstate.PeerStatus, error) {
	if s == nil || s.BackendState != "Running" || !live(s.Self) || string(s.Self.ID) != q.Self || int64(s.Self.UserID) != q.Owner {
		return nil, noPeer
	}
	var found *ipnstate.PeerStatus
	for _, p := range s.Peer {
		if p == nil {
			continue
		}
		if privateIP(p).String() != q.Address && string(p.ID) != q.Peer {
			continue
		}
		if found != nil || !trusted(s, p) || !live(p) || privateIP(p).String() != q.Address || string(p.ID) != q.Peer {
			return nil, noPeer
		}
		if drop && (p.TaildropTarget != ipnstate.TaildropTargetAvailable || p.NoFileSharingReason != "") {
			return nil, noPeer
		}
		found = p
	}
	if found == nil {
		return nil, noPeer
	}
	return found, nil
}
func ping(ctx context.Context, lc *local.Client, q request) (result, error) {
	outcome := result{"ok": true, "kind": "timeout"}
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return outcome, nil
			case <-time.After(350 * time.Millisecond):
			}
		}
		s, err := lc.Status(ctx)
		if err != nil {
			return nil, noPeer
		}
		peer, err := verify(s, q, false)
		if err != nil {
			return nil, noPeer
		}
		one, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
		reply, err := lc.Ping(one, privateIP(peer), tailcfg.PingDisco)
		cancel()
		if err != nil || reply == nil || reply.Err != "" || reply.NodeIP != q.Address {
			continue
		}
		kind := "reachable"
		if reply.DERPRegionID != 0 || reply.PeerRelay != "" {
			kind = "relay"
		} else if reply.Endpoint != "" {
			kind = "direct"
		}
		outcome = result{"ok": true, "kind": kind, "ms": max(1, min(99999, int(math.Round(reply.LatencySeconds*1000))))}
		if kind == "direct" {
			break
		}
	}
	return outcome, nil
}
