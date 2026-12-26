// Package cacert is the strict reader of the attachment type ca-certificate (plan 60 §3.3, ADR-0092): the root or
// intermediate certificate of a private CA for the web sites of the overlay. It reads DER with cryptobyte and
// accepts only the fields of a fixed list; it does not use crypto/x509, whose rules change with the Go version, so
// that each server node and each agent of two releases gets the same result. A change of the rules is a new feature
// gate (plan 60 §3.3).
//
// The reader does not check the signature: the device of the user trusts the certificate as an anchor, and the
// owners approve its fingerprint.
package cacert

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/consent"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// MaxSize is the largest DER certificate (plan 60 §3.1: an attachment has at most 16 KiB).
const MaxSize = 16 << 10

// maxSubject limits each value of the subject.
const maxSubject = 200

// Cert is a CA certificate that passed the reader.
type Cert struct {
	DER          []byte
	Fingerprint  [32]byte // SHA-256 of DER
	Subject      string   // the attributes, for example "CN=Acme root, O=Acme"
	NotBefore    time.Time
	NotAfter     time.Time
	KeyType      string // ecdsa-p256, ecdsa-p384, ed25519, rsa-<bits>
	PermittedDNS []string
	ExcludedDNS  []string
	PermittedIPs []netip.Prefix
	ExcludedIPs  []netip.Prefix
	SelfSigned   bool // the issuer and the subject are the same (a root)
}

// FingerprintHex is the SHA-256 fingerprint in hex, pairs separated by colons.
func (c *Cert) FingerprintHex() string {
	h := hex.EncodeToString(c.Fingerprint[:])
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(strings.ToUpper(h[i : i+2]))
	}
	return b.String()
}

// PEM returns the certificate in PEM.
func (c *Cert) PEM() []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER}) }

// AllIPsExcluded reports whether the certificate excludes all IPv4 and IPv6 addresses.
func (c *Cert) AllIPsExcluded() bool {
	return slices.Contains(c.ExcludedIPs, netip.MustParsePrefix("0.0.0.0/0")) &&
		slices.Contains(c.ExcludedIPs, netip.MustParsePrefix("::/0"))
}

// FromPEM returns the DER bytes of a PEM text with exactly one certificate and nothing else.
func FromPEM(text []byte) ([]byte, error) {
	block, rest := pem.Decode(text)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("a PEM certificate with headers")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("more than one PEM block, or data after the certificate")
	}
	return block.Bytes, nil
}

// The object identifiers of the list.
var (
	oidECDSASHA256  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSASHA384  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSASHA512  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidRSASHA256    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidRSASHA384    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidRSASHA512    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidEd25519      = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidECPublicKey  = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidRSA          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidP256         = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidP384         = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidBasic        = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKeyUsage     = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage  = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidNameConstr   = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidSubjectKeyID = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAuthKeyID    = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidServerAuth   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
)

// attributes are the short names of the subject attributes; other attributes show their object identifier.
var attributes = map[string]string{"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
	"2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "SERIALNUMBER"}

// errf is an error of the reader.
func errf(format string, args ...any) error {
	return fmt.Errorf("the CA certificate: "+format, args...)
}

// Parse reads a CA certificate with the rules of plan 60 §3.3 that do not depend on the network. Check adds the rules
// of the network and of the time.
func Parse(der []byte) (*Cert, error) {
	if len(der) == 0 || len(der) > MaxSize {
		return nil, errf("the size must be 1 to %d bytes", MaxSize)
	}
	c := &Cert{DER: slices.Clone(der), Fingerprint: sha256.Sum256(der)}
	in := cryptobyte.String(der)
	var cert, tbs, sigAlg, tbsSigAlg cryptobyte.String
	var sig asn1.BitString
	if !in.ReadASN1(&cert, cbasn1.SEQUENCE) || !in.Empty() {
		return nil, errf("not one DER certificate (or data after it)")
	}
	if !cert.ReadASN1(&tbs, cbasn1.SEQUENCE) || !cert.ReadASN1Element(&sigAlg, cbasn1.SEQUENCE) ||
		!cert.ReadASN1BitString(&sig) || !cert.Empty() {
		return nil, errf("the structure of the certificate")
	}
	if err := signatureAlgorithm(sigAlg); err != nil {
		return nil, err
	}
	var version cryptobyte.String
	if !tbs.ReadASN1(&version, cbasn1.Tag(0).Constructed().ContextSpecific()) {
		return nil, errf("not X.509 version 3")
	}
	var v int64
	if !version.ReadASN1Int64WithTag(&v, cbasn1.INTEGER) || !version.Empty() || v != 2 {
		return nil, errf("not X.509 version 3")
	}
	var serial cryptobyte.String
	if !tbs.ReadASN1(&serial, cbasn1.INTEGER) || len(serial) == 0 || len(serial) > 21 {
		return nil, errf("the serial number")
	}
	if !tbs.ReadASN1Element(&tbsSigAlg, cbasn1.SEQUENCE) || !bytes.Equal(tbsSigAlg, sigAlg) {
		return nil, errf("the two signature algorithms are not the same")
	}
	var issuer, subject, validity, spki cryptobyte.String
	if !tbs.ReadASN1Element(&issuer, cbasn1.SEQUENCE) || !tbs.ReadASN1(&validity, cbasn1.SEQUENCE) ||
		!tbs.ReadASN1Element(&subject, cbasn1.SEQUENCE) || !tbs.ReadASN1(&spki, cbasn1.SEQUENCE) {
		return nil, errf("the structure of the certificate")
	}
	if _, err := name(issuer); err != nil {
		return nil, errf("the issuer: %v", err)
	}
	var err error
	if c.Subject, err = name(subject); err != nil {
		return nil, errf("the subject: %v", err)
	}
	c.SelfSigned = bytes.Equal(issuer, subject)
	if c.NotBefore, c.NotAfter, err = readValidity(validity); err != nil {
		return nil, err
	}
	if c.KeyType, err = publicKey(spki); err != nil {
		return nil, err
	}
	var exts cryptobyte.String
	if !tbs.ReadASN1(&exts, cbasn1.Tag(3).Constructed().ContextSpecific()) || !tbs.Empty() {
		return nil, errf("no extensions, or unique identifiers (not permitted)")
	}
	if err := c.extensions(exts); err != nil {
		return nil, err
	}
	return c, nil
}

// signatureAlgorithm accepts the algorithms of the list (not MD5, not SHA-1).
func signatureAlgorithm(alg cryptobyte.String) error {
	var seq cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !alg.ReadASN1(&seq, cbasn1.SEQUENCE) || !seq.ReadASN1ObjectIdentifier(&oid) {
		return errf("the signature algorithm")
	}
	switch {
	case oid.Equal(oidECDSASHA256), oid.Equal(oidECDSASHA384), oid.Equal(oidECDSASHA512), oid.Equal(oidEd25519):
		if !seq.Empty() {
			return errf("parameters of the signature algorithm %s", oid)
		}
	case oid.Equal(oidRSASHA256), oid.Equal(oidRSASHA384), oid.Equal(oidRSASHA512):
		var null cryptobyte.String // NULL or nothing
		if !seq.Empty() && (!seq.ReadASN1(&null, cbasn1.NULL) || len(null) != 0 || !seq.Empty()) {
			return errf("parameters of the signature algorithm %s", oid)
		}
	default:
		return errf("the signature algorithm %s is not permitted (ECDSA or RSA PKCS #1 v1.5 with SHA-256, SHA-384 or SHA-512, or Ed25519)", oid)
	}
	return nil
}

// name reads a distinguished name: only printable and UTF-8 strings that pass the text check of the documents.
func name(raw cryptobyte.String) (string, error) {
	var seq cryptobyte.String
	if !raw.ReadASN1(&seq, cbasn1.SEQUENCE) || !raw.Empty() {
		return "", errors.New("not a name")
	}
	var parts []string
	for !seq.Empty() {
		var set cryptobyte.String
		if !seq.ReadASN1(&set, cbasn1.SET) || set.Empty() {
			return "", errors.New("not a name")
		}
		for !set.Empty() {
			var atv cryptobyte.String
			var oid asn1.ObjectIdentifier
			var tag cbasn1.Tag
			var value cryptobyte.String
			if !set.ReadASN1(&atv, cbasn1.SEQUENCE) || !atv.ReadASN1ObjectIdentifier(&oid) ||
				!atv.ReadAnyASN1(&value, &tag) || !atv.Empty() {
				return "", errors.New("not a name")
			}
			if tag != cbasn1.PrintableString && tag != cbasn1.UTF8String {
				return "", fmt.Errorf("the attribute %s is not a printable or UTF-8 string", oid)
			}
			s := string(value)
			if tag == cbasn1.PrintableString && !printable(s) {
				return "", fmt.Errorf("the attribute %s is not a printable string", oid)
			}
			if s == "" {
				return "", fmt.Errorf("the attribute %s is empty", oid)
			}
			if err := consent.CheckText("the attribute "+oid.String(), s, maxSubject, false); err != nil {
				return "", err
			}
			key, ok := attributes[oid.String()]
			if !ok {
				key = oid.String()
			}
			parts = append(parts, key+"="+s)
		}
	}
	return strings.Join(parts, ", "), nil
}

// printable reports whether s has only the characters of PrintableString.
func printable(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(" '()+,-./:=?", r):
		default:
			return false
		}
	}
	return true
}

// readValidity reads the validity: UTCTime or GeneralizedTime, the start before the end.
func readValidity(v cryptobyte.String) (time.Time, time.Time, error) {
	read := func() (time.Time, bool) {
		var t time.Time
		switch {
		case v.PeekASN1Tag(cbasn1.UTCTime):
			return t, v.ReadASN1UTCTime(&t)
		case v.PeekASN1Tag(cbasn1.GeneralizedTime):
			return t, v.ReadASN1GeneralizedTime(&t)
		}
		return t, false
	}
	start, ok1 := read()
	end, ok2 := read()
	if !ok1 || !ok2 || !v.Empty() || !start.Before(end) {
		return time.Time{}, time.Time{}, errf("the validity")
	}
	return start.UTC(), end.UTC(), nil
}

// publicKey accepts ECDSA P-256 or P-384, Ed25519, or RSA with 2048 bits or more.
func publicKey(spki cryptobyte.String) (string, error) {
	var alg cryptobyte.String
	var oid asn1.ObjectIdentifier
	var key asn1.BitString
	if !spki.ReadASN1(&alg, cbasn1.SEQUENCE) || !alg.ReadASN1ObjectIdentifier(&oid) || !spki.ReadASN1BitString(&key) ||
		!spki.Empty() || key.BitLength%8 != 0 {
		return "", errf("the public key")
	}
	switch {
	case oid.Equal(oidECPublicKey):
		var curve asn1.ObjectIdentifier
		if !alg.ReadASN1ObjectIdentifier(&curve) || !alg.Empty() {
			return "", errf("the curve of the public key")
		}
		typ, size := "ecdsa-p256", 65
		switch {
		case curve.Equal(oidP384):
			typ, size = "ecdsa-p384", 97
		case !curve.Equal(oidP256):
			return "", errf("the curve %s is not permitted (P-256 or P-384)", curve)
		}
		if len(key.Bytes) != size || key.Bytes[0] != 4 {
			return "", errf("the point of the public key")
		}
		curveOf := ecdh.P256
		if size == 97 {
			curveOf = ecdh.P384
		}
		if _, err := curveOf().NewPublicKey(key.Bytes); err != nil { // the point is on the curve
			return "", errf("the point of the public key: %v", err)
		}
		return typ, nil
	case oid.Equal(oidEd25519):
		if !alg.Empty() || len(key.Bytes) != 32 {
			return "", errf("the Ed25519 public key")
		}
		return "ed25519", nil
	case oid.Equal(oidRSA):
		var null cryptobyte.String
		if !alg.ReadASN1(&null, cbasn1.NULL) || len(null) != 0 || !alg.Empty() {
			return "", errf("the parameters of the RSA key")
		}
		k := cryptobyte.String(key.Bytes)
		var seq, n cryptobyte.String
		var e int64
		if !k.ReadASN1(&seq, cbasn1.SEQUENCE) || !k.Empty() || !seq.ReadASN1(&n, cbasn1.INTEGER) ||
			!seq.ReadASN1Int64WithTag(&e, cbasn1.INTEGER) || !seq.Empty() || len(n) < 2 || n[0] != 0 || n[1] < 0x80 ||
			e < 3 || e%2 == 0 {
			return "", errf("the RSA public key")
		}
		bits := (len(n) - 1) * 8
		if bits < 2048 {
			return "", errf("the RSA key has %d bits (2048 or more)", bits)
		}
		return fmt.Sprintf("rsa-%d", bits), nil
	}
	return "", errf("the key type %s is not permitted", oid)
}

// extensions reads the extensions: only those of the list, each once; the basic constraints, the key usage, the
// extended key usage and the name constraints must be there.
func (c *Cert) extensions(raw cryptobyte.String) error {
	var seq cryptobyte.String
	if !raw.ReadASN1(&seq, cbasn1.SEQUENCE) || !raw.Empty() {
		return errf("the extensions")
	}
	seen := map[string]bool{}
	for !seq.Empty() {
		var ext, value cryptobyte.String
		var oid asn1.ObjectIdentifier
		critical := false
		if !seq.ReadASN1(&ext, cbasn1.SEQUENCE) || !ext.ReadASN1ObjectIdentifier(&oid) {
			return errf("an extension")
		}
		if ext.PeekASN1Tag(cbasn1.BOOLEAN) {
			// DER: the default FALSE is not encoded.
			if !ext.ReadASN1Boolean(&critical) || !critical {
				return errf("the extension %s: critical FALSE is not DER", oid)
			}
		}
		if !ext.ReadASN1(&value, cbasn1.OCTET_STRING) || !ext.Empty() {
			return errf("the extension %s", oid)
		}
		if seen[oid.String()] {
			return errf("the extension %s is there two times", oid)
		}
		seen[oid.String()] = true
		var err error
		switch {
		case oid.Equal(oidBasic):
			err = basicConstraints(value, critical)
		case oid.Equal(oidKeyUsage):
			err = keyUsage(value)
		case oid.Equal(oidExtKeyUsage):
			err = extKeyUsage(value)
		case oid.Equal(oidNameConstr):
			if !critical {
				return errf("the name constraints must be critical")
			}
			err = c.nameConstraints(value)
		case oid.Equal(oidSubjectKeyID):
			var id cryptobyte.String
			if critical || !value.ReadASN1(&id, cbasn1.OCTET_STRING) || !value.Empty() {
				err = errf("the subject key ID")
			}
		case oid.Equal(oidAuthKeyID):
			var id cryptobyte.String
			if critical || !value.ReadASN1(&id, cbasn1.SEQUENCE) || !value.Empty() {
				err = errf("the authority key ID")
			}
		default:
			return errf("the extension %s is not permitted (only the basic constraints, the key usage, the extended "+
				"key usage, the name constraints and the key IDs)", oid)
		}
		if err != nil {
			return err
		}
	}
	for _, need := range []struct {
		oid  asn1.ObjectIdentifier
		what string
	}{{oidBasic, "basic constraints (a CA)"}, {oidKeyUsage, "key usage keyCertSign"},
		{oidExtKeyUsage, "extended key usage serverAuth"}, {oidNameConstr, "name constraints"}} {
		if !seen[need.oid.String()] {
			return errf("no %s", need.what)
		}
	}
	return nil
}

// basicConstraints: critical, cA TRUE, a path length or nothing.
func basicConstraints(v cryptobyte.String, critical bool) error {
	var seq cryptobyte.String
	ca := false
	if !critical || !v.ReadASN1(&seq, cbasn1.SEQUENCE) || !v.Empty() || !seq.PeekASN1Tag(cbasn1.BOOLEAN) ||
		!seq.ReadASN1Boolean(&ca) || !ca {
		return errf("not a CA (the basic constraints must be critical with cA)")
	}
	if !seq.Empty() {
		var n int64
		if !seq.ReadASN1Int64WithTag(&n, cbasn1.INTEGER) || n < 0 || !seq.Empty() {
			return errf("the path length")
		}
	}
	return nil
}

// keyUsage: keyCertSign, and cRLSign or nothing else.
func keyUsage(v cryptobyte.String) error {
	var bits asn1.BitString
	if !v.ReadASN1BitString(&bits) || !v.Empty() || bits.At(5) != 1 {
		return errf("the key usage must have keyCertSign")
	}
	for i := range bits.BitLength {
		if i != 5 && i != 6 && bits.At(i) == 1 {
			return errf("the key usage has the bit %d (only keyCertSign and cRLSign)", i)
		}
	}
	return nil
}

// extKeyUsage: serverAuth and nothing else.
func extKeyUsage(v cryptobyte.String) error {
	var seq cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !v.ReadASN1(&seq, cbasn1.SEQUENCE) || !v.Empty() || !seq.ReadASN1ObjectIdentifier(&oid) || !seq.Empty() ||
		!oid.Equal(oidServerAuth) {
		return errf("the extended key usage must be serverAuth and nothing else")
	}
	return nil
}

// nameConstraints reads the permitted and the excluded subtrees: only DNS names and IP addresses, no minimum and
// no maximum.
func (c *Cert) nameConstraints(v cryptobyte.String) error {
	var seq cryptobyte.String
	if !v.ReadASN1(&seq, cbasn1.SEQUENCE) || !v.Empty() || seq.Empty() {
		return errf("the name constraints")
	}
	for i, tag := range []cbasn1.Tag{cbasn1.Tag(0).Constructed().ContextSpecific(),
		cbasn1.Tag(1).Constructed().ContextSpecific()} {
		var trees cryptobyte.String
		var present bool
		if !seq.ReadOptionalASN1(&trees, &present, tag) {
			return errf("the name constraints")
		}
		if present && trees.Empty() {
			return errf("empty subtrees in the name constraints")
		}
		dns, ips := &c.PermittedDNS, &c.PermittedIPs
		if i == 1 {
			dns, ips = &c.ExcludedDNS, &c.ExcludedIPs
		}
		for !trees.Empty() {
			var tree, base cryptobyte.String
			var tag cbasn1.Tag
			if !trees.ReadASN1(&tree, cbasn1.SEQUENCE) || !tree.ReadAnyASN1(&base, &tag) || !tree.Empty() {
				return errf("a subtree of the name constraints (no minimum and no maximum)")
			}
			switch tag {
			case cbasn1.Tag(2).ContextSpecific(): // dNSName
				if !dnsConstraint(string(base)) {
					return errf("the DNS name %q of the name constraints", string(base))
				}
				*dns = append(*dns, string(base))
			case cbasn1.Tag(7).ContextSpecific(): // iPAddress: the address and the mask
				p, err := prefix(base)
				if err != nil {
					return err
				}
				*ips = append(*ips, p)
			default:
				return errf("the name constraints have a name type other than DNS names and IP addresses")
			}
		}
	}
	if !seq.Empty() {
		return errf("the name constraints")
	}
	return nil
}

// dnsConstraint reports whether d is a DNS name of a name constraint that crypto/x509 also reads (SR-2026-12-26b,
// S-588): one optional dot at the start, then labels that are not empty, each of printable ASCII without a space.
func dnsConstraint(d string) bool {
	d = strings.TrimPrefix(d, ".")
	if d == "" {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" {
			return false
		}
		for i := 0; i < len(l); i++ {
			if l[i] < 0x21 || l[i] > 0x7e {
				return false
			}
		}
	}
	return true
}

// prefix reads an IP address with its mask; the mask must be contiguous and the address must have no bits after it.
func prefix(b []byte) (netip.Prefix, error) {
	if len(b) != 8 && len(b) != 32 {
		return netip.Prefix{}, errf("an IP range of the name constraints")
	}
	half := len(b) / 2
	addr, _ := netip.AddrFromSlice(b[:half])
	ones, zero := 0, false
	for _, m := range b[half:] {
		for bit := 7; bit >= 0; bit-- {
			switch on := m>>bit&1 == 1; {
			case on && zero:
				return netip.Prefix{}, errf("an IP mask of the name constraints is not contiguous")
			case on:
				ones++
			default:
				zero = true
			}
		}
	}
	p := netip.PrefixFrom(addr, ones)
	if p.Masked() != p {
		return netip.Prefix{}, errf("the IP range %s of the name constraints has bits after the mask", p)
	}
	return p, nil
}

// StartTolerance is the time by which the start of the validity can be after now: the clock of the computer that
// made the certificate can be ahead of the clock of the server or of the device. The end of the validity is exact.
const StartTolerance = 5 * time.Minute

// Check applies the rules of the network and of the time (plan 60 §3.3): the zone has two or more labels; each
// permitted DNS subtree is the zone or below it; each permitted IP range is in an overlay range, or the certificate
// excludes all addresses; the certificate is valid at now.
func (c *Cert) Check(zone string, overlays []netip.Prefix, now time.Time) error {
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	if strings.Count(zone, ".") < 1 {
		return errf("the zone %s of the network has one label: a CA certificate needs a zone with two or more", zone)
	}
	if now.Add(StartTolerance).Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return errf("not valid now (%s to %s)", c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339))
	}
	if len(c.PermittedDNS) == 0 {
		return errf("no permitted DNS name (the zone %s or a name below it)", zone)
	}
	for _, d := range c.PermittedDNS {
		if d == "" || d != strings.ToLower(d) || strings.HasPrefix(d, ".") || (d != zone && !strings.HasSuffix(d, "."+zone)) {
			return errf("the permitted DNS name %q is not the zone %s or a name below it (lower case, no dot at the start)",
				d, zone)
		}
	}
	if len(c.PermittedIPs) == 0 && !c.AllIPsExcluded() {
		return errf("no limit of the IP addresses: permit only the overlay ranges, or exclude 0.0.0.0/0 and ::/0")
	}
	for _, p := range c.PermittedIPs {
		if !slices.ContainsFunc(overlays, func(o netip.Prefix) bool { return o.Bits() <= p.Bits() && o.Contains(p.Addr()) }) {
			return errf("the permitted IP range %s is not in an overlay range of the network", p)
		}
	}
	return nil
}

// PrivateZone reports whether the zone is below a name that is not public: internal, home.arpa, local or test. The
// review warns for another zone ("make sure that the organization owns this domain").
func PrivateZone(zone string) bool {
	zone = strings.ToLower(strings.TrimSuffix(zone, "."))
	for _, s := range []string{"internal", "home.arpa", "local", "test"} {
		if strings.HasSuffix(zone, "."+s) {
			return true
		}
	}
	return false
}

// Read parses and checks a certificate (Parse, then Check).
func Read(der []byte, zone string, overlays []netip.Prefix, now time.Time) (*Cert, error) {
	c, err := Parse(der)
	if err != nil {
		return nil, err
	}
	if err := c.Check(zone, overlays, now); err != nil {
		return nil, err
	}
	return c, nil
}

// FileName is the name of the saved file (plan 60 §5): <network name>-ca-<first 8 characters of the fingerprint>.crt.
func (c *Cert) FileName(network string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(network) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	n := strings.Trim(b.String(), "-")
	if n == "" {
		n = "network"
	}
	return n + "-ca-" + hex.EncodeToString(c.Fingerprint[:4]) + ".crt"
}

// NoSaveText is the text of a frontend on a platform that does not enforce the limits (plan 60 §5.1).
const NoSaveText = "On this platform, a certificate of this kind is not limited to the web sites of the network. " +
	"Magrathea does not offer it here."

// SavePermitted reports whether a frontend on the platform goos offers "save" (plan 60 §5.1, the spike ca-trust):
// only where the trust store of the platform enforces the limits. Android does not apply the name constraints of a
// root of the user; OpenBSD and FreeBSD are not tested.
func SavePermitted(goos string) bool {
	switch goos {
	case "linux", "windows", "darwin":
		return true
	}
	return false
}

// Notice is the fixed text of Magrathea under an attachment (plan 60 §5).
func (c *Cert) Notice() string {
	return "A device that trusts this certificate accepts the web sites of " + strings.Join(c.PermittedDNS, ", ") +
		" that the admins of this network make. The certificate is not valid for other web sites. Magrathea does not " +
		"install it. Trust it only for web sites, and remove it when you leave the network."
}
