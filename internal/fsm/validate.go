package fsm

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
)

// label is the rule for names (plans/15): a DNS label.
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validName(s string) bool { return label.MatchString(s) }

// validZone accepts a DNS name of lower-case labels (for example home.internal).
func validZone(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !validName(l) {
			return false
		}
	}
	return true
}

// Roles that the FSM knows (plans/11, plans/13).
var knownRoles = map[string]bool{"owner": true, "admin": true, "approver": true, "viewer": true,
	"monitor":    true, // monitor: only telemetry (plans/12, step 0.6h1)
	RoleDebugger: true} // debugger: queries of open debug sessions (release 0.17, question 135)

func checkRoles(roles []string) error {
	seen := map[string]bool{}
	for _, r := range roles {
		if !knownRoles[r] {
			return reject("unknown role %q", r)
		}
		if seen[r] {
			return reject("role %q twice", r)
		}
		seen[r] = true
	}
	return nil
}

var approvalModes = map[string]bool{"auto": true, "auto-restricted": true, "approval": true, "holding": true}

// Limits of the network prefixes. IPv4: host numbers 1–15 for nodes, devices from 16 (plans/15), so at least a
// /24. IPv6: a /64, so that the host number fits in the interface ID.
const (
	minPrefix4 = 8
	maxPrefix4 = 24
	prefix6    = 64
)

func parseCIDR4(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() < minPrefix4 || p.Bits() > maxPrefix4 {
		return netip.Prefix{}, reject("cidr4 %q: need a masked IPv4 prefix from /%d to /%d", s, minPrefix4, maxPrefix4)
	}
	return p, nil
}

func parseCIDR6(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p != p.Masked() || p.Bits() != prefix6 {
		return netip.Prefix{}, reject("cidr6 %q: need a masked IPv6 /%d", s, prefix6)
	}
	return p, nil
}

// LeaseAddrs returns the addresses of host number n in the networks cidr4 and cidr6 (the check of the signer, plan 30
// step 3).
func LeaseAddrs(cidr4, cidr6 string, n uint32) (netip.Addr, netip.Addr, error) {
	p4, err := parseCIDR4(cidr4)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	p6, err := parseCIDR6(cidr6)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	return hostAddrs(p4, p6, n)
}

// hostAddrs returns the IPv4 and IPv6 address with host number n (plans/15: the same host number in both).
func hostAddrs(p4, p6 netip.Prefix, n uint32) (netip.Addr, netip.Addr, error) {
	size := uint64(1) << (32 - p4.Bits())
	if n == 0 || uint64(n) >= size-1 { // not the network address, not the broadcast address
		return netip.Addr{}, netip.Addr{}, reject("host number %d outside %s", n, p4)
	}
	b4 := p4.Addr().As4()
	v4 := binary.BigEndian.Uint32(b4[:]) + n
	binary.BigEndian.PutUint32(b4[:], v4)
	b6 := p6.Addr().As16()
	binary.BigEndian.PutUint64(b6[8:], uint64(n))
	return netip.AddrFrom4(b4), netip.AddrFrom16(b6), nil
}

// RevisionHash returns the hash of a revision in the hash chain (plans/11):
// SHA-256("magrathea/v1/revision" 0x00 network_id 0x00 uint64be(number) uint8(len(prev)) prev SHA-256(content)).
// content is the payload of the command that makes the revision, as in the log: ApplyChangeSet (the signed change
// set, the approvals and the time), or InitNetwork for revision 0.
func RevisionHash(networkID string, number uint64, prev, content []byte) []byte {
	h := sha256.New()
	h.Write([]byte("magrathea/v1/revision\x00"))
	h.Write([]byte(networkID))
	h.Write([]byte{0})
	h.Write(binary.BigEndian.AppendUint64(nil, number))
	h.Write([]byte{byte(len(prev))})
	h.Write(prev)
	c := sha256.Sum256(content)
	h.Write(c[:])
	return h.Sum(nil)
}

func checkLen(what string, b []byte, n int) error {
	if len(b) != n {
		return reject("%s: %d bytes, want %d", what, len(b), n)
	}
	return nil
}

func checkText(what, s string, max int) error {
	if s == "" || len(s) > max {
		return reject("%s: empty or longer than %d bytes", what, max)
	}
	return nil
}
