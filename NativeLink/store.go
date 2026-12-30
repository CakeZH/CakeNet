package main

import (
	"bytes"
	"cakenet.local/link/internal/trust"
	"errors"
	"net/netip"
	"strings"
)

const maxState = 16 << 10

var badState = errors.New("private pair storage unavailable")

// Only these three items can survive a restart. Services, cookies, PINs,
// URLs, SSH credentials and all listener permissions stay out of this file.
type settings struct {
	Identity trust.Identity
	Peer     []byte
	Endpoint string
}

func (s settings) valid() bool {
	if _, e := s.Identity.TLS(trust.Device); e != nil {
		return false
	}
	if len(s.Peer) == 0 {
		return s.Endpoint == ""
	}
	if _, e := trust.Parse(s.Peer, trust.Device); e != nil || bytes.Equal(s.Peer, s.Identity.Cert) {
		return false
	}
	return validAddress(s.Endpoint)
}
func validAddress(a string) bool {
	if trust.PrivateIP(a) {
		return true
	}
	ip, e := netip.ParseAddr(a)
	return e == nil && ip.String() == a && trust.PublicIP(ip)
}
func (s settings) paired() bool { return len(s.Peer) > 0 }
func (s settings) match(q request) bool {
	return s.paired() && trust.Fingerprint(s.Peer) == q.Peer && trust.Fingerprint(s.Identity.Cert) == q.Self
}
func (s settings) pair(code, address string, listen bool) (settings, error) {
	card, suggested, _ := strings.Cut(strings.TrimSpace(code), "~")
	peer, e := trust.ReadCard(card)
	if e != nil || s.paired() || bytes.Equal(peer, s.Identity.Cert) || suggested != "" && !validAddress(suggested) {
		return s, badState
	}
	if address == "" && !listen {
		address = suggested
	}
	if !validAddress(address) || listen && (!trust.PrivateIP(address) || !localLAN(address)) {
		return s, badState
	}
	s.Peer = peer
	s.Endpoint = address
	return s, nil
}
