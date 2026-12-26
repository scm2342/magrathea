package cacert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var (
	now      = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	zone     = "acme.internal"
	overlays = []netip.Prefix{netip.MustParsePrefix("10.87.0.0/16")}
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// template is a root that passes all rules.
func template() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:                big.NewInt(42),
		Subject:                     pkix.Name{CommonName: "Acme root", Organization: []string{"Acme"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(365 * 24 * time.Hour),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{zone},
		PermittedIPRanges:           []*net.IPNet{mustCIDR("10.87.0.0/16")},
	}
}

var p256, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

func create(t testing.TB, tpl *x509.Certificate, key crypto.Signer) []byte {
	t.Helper()
	if key == nil {
		key = p256
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestRead(t *testing.T) {
	der := create(t, template(), nil)
	c, err := Read(der, zone, overlays, now)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "CN=Acme root, O=Acme" && c.Subject != "O=Acme, CN=Acme root" {
		t.Errorf("subject %q", c.Subject)
	}
	if !c.SelfSigned || c.KeyType != "ecdsa-p256" || len(c.PermittedDNS) != 1 || c.PermittedIPs[0].String() != "10.87.0.0/16" {
		t.Errorf("fields %+v", c)
	}
	if !strings.HasPrefix(c.FileName("Acme Net"), "acme-net-ca-") || !strings.HasSuffix(c.FileName("x"), ".crt") ||
		len(c.FileName("x")) != len("x-ca-12345678.crt") {
		t.Errorf("file name %s", c.FileName("Acme Net"))
	}
	if len(c.FingerprintHex()) != 32*3-1 {
		t.Errorf("fingerprint %s", c.FingerprintHex())
	}
	back, err := FromPEM(c.PEM())
	if err != nil || string(back) != string(der) {
		t.Errorf("PEM: %v", err)
	}
	if !strings.Contains(c.Notice(), zone) {
		t.Errorf("notice %s", c.Notice())
	}

	// The other permitted forms: a name below the zone, all addresses excluded, other keys, an intermediate.
	tpl := template()
	tpl.PermittedDNSDomains = []string{"k8s." + zone, zone}
	tpl.PermittedIPRanges = nil
	tpl.ExcludedIPRanges = []*net.IPNet{mustCIDR("0.0.0.0/0"), mustCIDR("::/0")}
	if _, err := Read(create(t, tpl, nil), zone, overlays, now); err != nil {
		t.Errorf("excluded addresses: %v", err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	r2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	for typ, key := range map[string]crypto.Signer{"ecdsa-p384": p384, "ed25519": ed, "rsa-2048": r2048} {
		if c, err := Read(create(t, template(), key), zone, overlays, now); err != nil || c.KeyType != typ {
			t.Errorf("%s: %v", typ, err)
		}
	}
	root := template()
	inter := template()
	inter.Subject = pkix.Name{CommonName: "Acme k8s"}
	inter.PermittedDNSDomains = []string{"k8s." + zone}
	ider, err := x509.CreateCertificate(rand.Reader, inter, root, p384.Public(), p256)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := Read(ider, zone, overlays, now); err != nil || c.SelfSigned {
		t.Errorf("intermediate: %v", err)
	}
}

// TestRules: each certificate breaks only one rule of plan 60 §3.3.
func TestRules(t *testing.T) {
	r1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	cases := []struct {
		name string
		edit func(*x509.Certificate)
		key  crypto.Signer
		want string
	}{
		{"not a CA", func(c *x509.Certificate) { c.IsCA = false; c.KeyUsage = x509.KeyUsageDigitalSignature }, nil, "CA"},
		{"no keyCertSign", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign }, nil, "keyCertSign"},
		{"digital signature", func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageDigitalSignature }, nil, "bit 0"},
		{"no extended key usage", func(c *x509.Certificate) { c.ExtKeyUsage = nil }, nil, "extended key usage"},
		{"client auth too", func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		}, nil, "serverAuth and nothing else"},
		{"any use", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }, nil, "serverAuth"},
		{"no name constraints", func(c *x509.Certificate) { c.PermittedDNSDomains, c.PermittedIPRanges = nil, nil }, nil,
			"name constraints"},
		{"not critical", func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false }, nil, "critical"},
		{"other zone", func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"example.com"} }, nil, "not the zone"},
		{"suffix only", func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"evilacme.internal"} }, nil, "not the zone"},
		{"leading dot", func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"." + zone} }, nil, "dot at the start"},
		{"upper case", func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"ACME.internal"} }, nil, "lower case"},
		{"no DNS", func(c *x509.Certificate) { c.PermittedDNSDomains = nil }, nil, "no permitted DNS"},
		{"no IP limit", func(c *x509.Certificate) { c.PermittedIPRanges = nil }, nil, "no limit of the IP"},
		{"only IPv4 excluded", func(c *x509.Certificate) {
			c.PermittedIPRanges = nil
			c.ExcludedIPRanges = []*net.IPNet{mustCIDR("0.0.0.0/0")}
		}, nil, "no limit of the IP"},
		{"IP outside", func(c *x509.Certificate) { c.PermittedIPRanges = []*net.IPNet{mustCIDR("10.0.0.0/8")} }, nil,
			"not in an overlay"},
		{"email", func(c *x509.Certificate) { c.PermittedEmailAddresses = []string{"a@acme.internal"} }, nil, "name type"},
		{"URI", func(c *x509.Certificate) { c.PermittedURIDomains = []string{"acme.internal"} }, nil, "name type"},
		{"other extension", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: []byte{5, 0}}}
		}, nil, "not permitted"},
		{"CRL distribution", func(c *x509.Certificate) { c.CRLDistributionPoints = []string{"http://x"} }, nil, "not permitted"},
		{"expired", func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) }, nil, "not valid now"},
		{"not yet", func(c *x509.Certificate) { c.NotBefore = now.Add(StartTolerance + time.Minute) }, nil, "not valid now"},
		{"control character", func(c *x509.Certificate) { c.Subject.CommonName = "Acme\x07" }, nil, "attribute"},
		{"short RSA", nil, r1024, "1024 bits"},
		{"P-224", nil, p224, "curve"},
		{"SHA-1", func(c *x509.Certificate) { c.SignatureAlgorithm = x509.ECDSAWithSHA1 }, nil, "signature algorithm"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tpl := template()
			if c.edit != nil {
				c.edit(tpl)
			}
			der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub(c.key), signer(c.key))
			if err != nil {
				if c.name == "SHA-1" || c.name == "P-224" {
					t.Skipf("crypto/x509 does not make it: %v", err)
				}
				t.Fatal(err)
			}
			_, err = Read(der, zone, overlays, now)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}

	// A zone with one label.
	if _, err := Read(create(t, template(), nil), "internal", overlays, now); err == nil || !strings.Contains(err.Error(), "one label") {
		t.Errorf("one label: %v", err)
	}
}

func pub(k crypto.Signer) crypto.PublicKey {
	if k == nil {
		return p256.Public()
	}
	return k.Public()
}

func signer(k crypto.Signer) crypto.Signer {
	if k == nil {
		return p256
	}
	// A key that crypto/x509 refuses to sign with: sign with P-256, the reader reads the public key.
	if _, ok := k.(*ecdsa.PrivateKey); ok && k.(*ecdsa.PrivateKey).Curve == elliptic.P224() {
		return p256
	}
	if r, ok := k.(*rsa.PrivateKey); ok && r.N.BitLen() < 2048 {
		return p256
	}
	return k
}

// TestDER: the reader refuses data after the certificate, a truncation and changed bytes without a panic.
// TestStartTolerance: the clock of the computer that made the CA can be ahead of the clock of the server. A start
// shortly after the time of the change set is accepted; the end stays exact.
func TestStartTolerance(t *testing.T) {
	tpl := template()
	tpl.NotBefore = now.Add(time.Minute)
	if _, err := Read(create(t, tpl, nil), zone, overlays, now); err != nil {
		t.Errorf("a start 1 minute after now: %v", err)
	}
	tpl = template()
	tpl.NotBefore = now.Add(StartTolerance)
	if _, err := Read(create(t, tpl, nil), zone, overlays, now); err != nil {
		t.Errorf("a start at the end of the tolerance: %v", err)
	}
}

func TestDER(t *testing.T) {
	der := create(t, template(), nil)
	if _, err := Parse(append(der, 0)); err == nil {
		t.Error("data after the certificate")
	}
	for i := range der {
		if _, err := Parse(der[:i]); err == nil {
			t.Errorf("truncated at %d", i)
		}
	}
	for i := range der {
		b := []byte(string(der))
		b[i] ^= 0xff
		_, _ = Parse(b) // no panic
	}
	if _, err := FromPEM(append(create(t, template(), nil), 'x')); err == nil {
		t.Error("FromPEM of DER")
	}
	c, _ := Parse(der)
	if _, err := FromPEM(append(c.PEM(), c.PEM()...)); err == nil {
		t.Error("two PEM blocks")
	}
}

func TestPrivateZone(t *testing.T) {
	for z, want := range map[string]bool{"acme.internal": true, "n.home.arpa": true, "x.test": true, "a.local": true,
		"n.example.org": false, "internal": false} {
		if PrivateZone(z) != want {
			t.Errorf("%s", z)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(create(f, template(), nil))
	tpl := template()
	tpl.ExcludedIPRanges = []*net.IPNet{mustCIDR("0.0.0.0/0"), mustCIDR("::/0")}
	f.Add(create(f, tpl, nil))
	f.Fuzz(func(t *testing.T, der []byte) {
		c, err := Parse(der)
		if err != nil {
			return
		}
		// A certificate that the reader accepts is also a certificate for crypto/x509 (the reader is stricter).
		if _, err := x509.ParseCertificate(der); err != nil {
			t.Errorf("the reader accepts what crypto/x509 refuses: %v", err)
		}
		_ = c.Check(zone, overlays, now)
	})
}

// TestParseDNSConstraintStrict (SR-2026-12-26b, S-588, a find of the check fuzz): a dNSName constraint with a control
// character or an empty label is refused, as crypto/x509 refuses it (the reader is stricter, never more lenient).
func TestParseDNSConstraintStrict(t *testing.T) {
	for _, d := range []string{"acme.in\aernal", "acme..internal", "acme.internal.", "ac me.internal"} {
		tpl := template()
		tpl.PermittedDNSDomains = []string{d}
		der := create(t, tpl, nil)
		if _, err := Parse(der); err == nil {
			_, xerr := x509.ParseCertificate(der)
			t.Errorf("%q: accepted (crypto/x509: %v)", d, xerr)
		}
	}
	tpl := template()
	tpl.ExcludedDNSDomains = []string{".bad.internal"}
	if _, err := Parse(create(t, tpl, nil)); err != nil {
		t.Errorf("a leading dot: %v", err)
	}
}
