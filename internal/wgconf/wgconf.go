// Package wgconf makes the wg-quick file of a WireGuard peer of a bridge (plan 58 §4). wg-quick runs keys such as
// PostUp as root, so the file is made only from parsed values: addresses and prefixes as netip values, the keys as
// 32 bytes, the port as a number, and the host name of the endpoint and the zone as DNS names. A value that does not
// parse gives an error; it never goes into the file.
package wgconf

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// Limits of the values (wg-quick and the WireGuard apps accept larger ones; these are enough for a peer).
const (
	maxAllowed = 512
	maxName    = 253
)

// Config is a parsed configuration of a peer.
type Config struct {
	PrivateKey []byte // 32 bytes, or nil: the user adds the own key
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	Search     string // the zone, a DNS name; can be empty
	MTU        int
	PublicKey  []byte // the key of the bridge, 32 bytes
	Host       string // the host of the endpoint: a DNS name or an address
	Port       uint16
	AllowedIPs []netip.Prefix
	Keepalive  int
}

// NewKey makes a WireGuard key pair (X25519).
func NewKey() (private, public []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// PublicKey returns the public key of a private key.
func PublicKey(private []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// FromResponse parses the values of the API. private is nil or the 32 bytes of the key that the frontend made.
func FromResponse(r *apiv1.GetWireGuardPeerConfigResponse, private []byte) (Config, error) {
	c := Config{PrivateKey: private, MTU: int(r.GetMtu()), Keepalive: int(r.GetKeepaliveS()), Search: r.GetZone()}
	if private != nil && len(private) != 32 {
		return Config{}, errors.New("the private key is not 32 bytes")
	}
	for _, a := range []string{r.GetAddress4(), r.GetAddress6()} {
		if a == "" {
			continue
		}
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return Config{}, fmt.Errorf("the address %q: %w", a, err)
		}
		c.Addresses = append(c.Addresses, p)
	}
	for _, a := range []string{r.GetDns4(), r.GetDns6()} {
		if a == "" {
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return Config{}, fmt.Errorf("the DNS address %q: %w", a, err)
		}
		c.DNS = append(c.DNS, ip)
	}
	key, err := base64.StdEncoding.DecodeString(r.GetBridgePublicKey())
	if err != nil {
		return Config{}, fmt.Errorf("the key of the bridge: %w", err)
	}
	c.PublicKey = key
	host, port, err := net.SplitHostPort(r.GetEndpoint())
	if err != nil {
		return Config{}, fmt.Errorf("the endpoint %q: %w", r.GetEndpoint(), err)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return Config{}, fmt.Errorf("the port of the endpoint %q: %w", r.GetEndpoint(), err)
	}
	c.Host, c.Port = host, uint16(n)
	for _, a := range r.GetAllowedIps() {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return Config{}, fmt.Errorf("the allowed network %q: %w", a, err)
		}
		c.AllowedIPs = append(c.AllowedIPs, p)
	}
	return c, c.Check()
}

// Check checks each value (also of a Config that the caller made).
func (c Config) Check() error {
	switch {
	case c.PrivateKey != nil && len(c.PrivateKey) != 32:
		return errors.New("the private key is not 32 bytes")
	case len(c.PublicKey) != 32:
		return errors.New("the key of the bridge is not 32 bytes")
	case len(c.Addresses) == 0:
		return errors.New("no address")
	case len(c.AllowedIPs) == 0 || len(c.AllowedIPs) > maxAllowed:
		return fmt.Errorf("%d allowed networks (1 to %d)", len(c.AllowedIPs), maxAllowed)
	case c.MTU != 0 && (c.MTU < 576 || c.MTU > 9000):
		return fmt.Errorf("the MTU %d", c.MTU)
	case c.Keepalive < 0 || c.Keepalive > 65535:
		return fmt.Errorf("the keepalive %d", c.Keepalive)
	case c.Port == 0:
		return errors.New("no port in the endpoint")
	case c.Search != "" && !DNSName(c.Search):
		return fmt.Errorf("the zone %q is not a DNS name", c.Search)
	}
	if ip, err := netip.ParseAddr(c.Host); err == nil {
		if ip.Zone() != "" { // S-404: a zone may hold each character, also a new line
			return fmt.Errorf("the host of the endpoint %q has a zone", c.Host)
		}
	} else if !DNSName(c.Host) {
		return fmt.Errorf("the host of the endpoint %q is not an address or a DNS name", c.Host)
	}
	for _, list := range [][]netip.Prefix{c.Addresses, c.AllowedIPs} {
		for _, p := range list {
			if !p.IsValid() || p.Addr().Zone() != "" {
				return fmt.Errorf("the network %v", p)
			}
		}
	}
	// S-410: the answer of one node can not make the peer a full tunnel or send its DNS queries outside the tunnel.
	for _, p := range c.AllowedIPs {
		if p.Addr().Is6() && p.Bits() < 16 || !p.Addr().Is6() && p.Bits() < 8 {
			return fmt.Errorf("the allowed network %v is too large", p)
		}
	}
	for _, a := range c.DNS {
		if !slices.ContainsFunc(c.AllowedIPs, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return fmt.Errorf("the DNS address %v is outside the allowed networks", a)
		}
	}
	for _, a := range c.DNS {
		if !a.IsValid() || a.Zone() != "" {
			return fmt.Errorf("the DNS address %v", a)
		}
	}
	return nil
}

// DNSName tells if s is a DNS name: labels of letters, digits and '-', separated by '.'; a final '.' is permitted.
func DNSName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > maxName {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// File makes the wg-quick file. Without a private key, the line PrivateKey has a placeholder in a comment, and the user
// adds the own key.
func (c Config) File() (string, error) {
	if err := c.Check(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	if c.PrivateKey != nil {
		fmt.Fprintf(&b, "PrivateKey = %s\n", base64.StdEncoding.EncodeToString(c.PrivateKey))
	} else {
		b.WriteString("# PrivateKey = <the private key of this peer>\n")
	}
	fmt.Fprintf(&b, "Address = %s\n", join(c.Addresses))
	if len(c.DNS) > 0 {
		dns := make([]string, 0, len(c.DNS)+1)
		for _, a := range c.DNS {
			dns = append(dns, a.String())
		}
		if c.Search != "" {
			dns = append(dns, strings.TrimSuffix(c.Search, "."))
		}
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	if c.MTU != 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", base64.StdEncoding.EncodeToString(c.PublicKey))
	host := c.Host
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	}
	fmt.Fprintf(&b, "Endpoint = %s\n", net.JoinHostPort(host, strconv.Itoa(int(c.Port))))
	fmt.Fprintf(&b, "AllowedIPs = %s\n", join(c.AllowedIPs))
	if c.Keepalive != 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.Keepalive)
	}
	out := b.String()
	// Defense in depth (S-404): each value is on its own line, without a control character.
	for line := range strings.Lines(out) {
		if strings.ContainsFunc(strings.TrimSuffix(line, "\n"), func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return "", fmt.Errorf("a control character in the line %q", line)
		}
	}
	return out, nil
}

func join(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}
