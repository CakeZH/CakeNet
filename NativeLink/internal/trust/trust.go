// Package trust contains only the public device-card format and TLS setup.
// Each end pins the other end's exact self-signed leaf. No external
// directory or system trust store is used for device identity.
package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	Device = "pair.cakenet.invalid"

	LinkProtocol = "cakenet-link/1"

	LANPort = 48531
)

var Err = errors.New("invalid device identity")

type Identity struct {
	Key  []byte
	Cert []byte
}

func New(name string) (Identity, error) {
	if name != Device {
		return Identity{}, Err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return Identity{}, err
	}
	now := time.Now().UTC()
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if name == Device {
		usage = append(usage, x509.ExtKeyUsageClientAuth)
	}
	leaf := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(5, 0, 0),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		return Identity{}, err
	}
	return Identity{Key: key.Seed(), Cert: der}, nil
}
func Parse(raw []byte, name string) (*x509.Certificate, error) {
	if len(raw) < 128 || len(raw) > 1024 {
		return nil, Err
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil || leaf.IsCA || leaf.PublicKeyAlgorithm != x509.Ed25519 || leaf.SignatureAlgorithm != x509.PureEd25519 ||
		len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != name || leaf.Subject.CommonName != name ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || !leaf.BasicConstraintsValid ||
		time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) ||
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return nil, Err
	}
	if name == Device && (len(leaf.ExtKeyUsage) != 2 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || leaf.ExtKeyUsage[1] != x509.ExtKeyUsageClientAuth) {
		return nil, Err
	}
	return leaf, nil
}
func (i Identity) TLS(name string) (tls.Certificate, error) {
	leaf, err := Parse(i.Cert, name)
	if err != nil || len(i.Key) != ed25519.SeedSize {
		return tls.Certificate{}, Err
	}
	key := ed25519.NewKeyFromSeed(i.Key)
	if !key.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		return tls.Certificate{}, Err
	}
	return tls.Certificate{Certificate: [][]byte{i.Cert}, PrivateKey: key, Leaf: leaf}, nil
}
func Fingerprint(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func Display(raw []byte) string {
	s := strings.ToUpper(Fingerprint(raw))
	if s == "" {
		return ""
	}
	return s[:6] + " " + s[6:12] + " " + s[12:18] + " " + s[18:24]
}

var encoding = base64.RawURLEncoding.Strict()

func Card(raw []byte) string { return "CN1." + encoding.EncodeToString(raw) }
func ReadCard(code string) ([]byte, error) {
	if len(code) > 1500 || !strings.HasPrefix(code, "CN1.") {
		return nil, Err
	}
	raw, err := encoding.DecodeString(code[4:])
	if err != nil || Card(raw) != code {
		return nil, Err
	}
	if _, err = Parse(raw, Device); err != nil {
		return nil, Err
	}
	return raw, nil
}
func PublicIP(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	v := ip.As4()
	return v[0] != 0 && !(v[0] == 100 && v[1] >= 64 && v[1] <= 127) &&
		!(v[0] == 198 && (v[1] == 18 || v[1] == 19)) && v[0] < 224 &&
		!(v[0] == 192 && v[1] == 0 && (v[2] == 0 || v[2] == 2)) &&
		!(v[0] == 198 && v[1] == 51 && v[2] == 100) && !(v[0] == 203 && v[1] == 0 && v[2] == 113)
}
func LANAddress(ip string) string { return net.JoinHostPort(ip, strconv.Itoa(LANPort)) }
func PrivateIP(s string) bool {
	p, e := netip.ParseAddr(s)
	return e == nil && p.String() == s && p.Is4() && p.IsPrivate() && p.As4()[3] != 0 && p.As4()[3] != 255
}

// TLS 1.3's certificate verification is required in both directions.
// Match the entire certificate again to exclude even a successor certificate
// with the same subject. A route decision never grants a service.
func Config(id Identity, peer []byte, server bool) (*tls.Config, error) {
	cert, err := id.TLS(Device)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	leaf, err := Parse(peer, Device)
	if err != nil || bytes.Equal(peer, id.Cert) {
		return nil, Err
	}
	pool.AddCert(leaf)
	c := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{LinkProtocol}, SessionTicketsDisabled: true,
		VerifyConnection: func(st tls.ConnectionState) error {
			if st.NegotiatedProtocol != LinkProtocol || len(st.VerifiedChains) == 0 || len(st.PeerCertificates) != 1 {
				return Err
			}
			if !bytes.Equal(st.PeerCertificates[0].Raw, peer) {
				return Err
			}
			return nil
		}}
	if server {
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = pool
	} else {
		c.RootCAs = pool
		c.ServerName = Device
	}
	return c, nil
}
func Handshake(ctx context.Context, raw net.Conn, cfg *tls.Config, server bool) (*tls.Conn, error) {
	var tc *tls.Conn
	if server {
		tc = tls.Server(raw, cfg)
	} else {
		tc = tls.Client(raw, cfg)
	}
	limit, done := context.WithTimeout(ctx, 9*time.Second)
	defer done()
	if err := tc.HandshakeContext(limit); err != nil {
		raw.Close()
		return nil, err
	}
	return tc, nil
}
