package pki

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

// Nebula checks the validity of the signing CA against the real clock (cert.TBSCertificate.Sign). Thus, the
// tests use the real time.
var t0 = time.Now().Truncate(time.Second)

func newCA(t *testing.T) *CA {
	t.Helper()
	ca, err := NewCA("node-a", 2*365*24*time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func pool(t *testing.T, cas ...*CA) *cert.CAPool {
	t.Helper()
	p := cert.NewCAPool()
	for _, ca := range cas {
		if err := p.AddCA(ca.Cert); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

var nets = []netip.Prefix{netip.MustParsePrefix("10.87.0.16/16"), netip.MustParsePrefix("fd12:3456:789a::10/64")}

func TestCAIsV2SelfSignedWithClockTolerance(t *testing.T) {
	ca := newCA(t)
	if ca.Cert.Version() != cert.Version2 || !ca.Cert.IsCA() || ca.Cert.Curve() != cert.Curve_CURVE25519 {
		t.Fatalf("CA: %v", ca.Cert)
	}
	if got := ca.Cert.NotBefore(); !got.Equal(t0.Add(-time.Hour)) {
		t.Fatalf("notBefore = %v", got)
	}
}

func TestIssueOperationalAndBootstrapWithSameKey(t *testing.T) {
	ca := newCA(t)
	pub, _, err := NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	groups, err := OperationalGroups([]string{"laptops"}, []string{"dev"}, []string{"dev", "eng"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	op, err := ca.Issue(HostCertRequest{Name: "laptop.alice.acme.internal", Networks: nets, Groups: groups, PublicKey: pub, Lifetime: 32 * time.Hour}, t0)
	if err != nil {
		t.Fatal(err)
	}
	boot, err := ca.Issue(HostCertRequest{Name: "laptop.alice.acme.internal", Networks: nets, Groups: BootstrapGroups(), PublicKey: pub, Lifetime: 90 * 24 * time.Hour}, t0)
	if err != nil {
		t.Fatal(err)
	}
	p := pool(t, ca)
	for _, c := range []cert.Certificate{op, boot} {
		if _, err := p.VerifyCertificate(t0, c); err != nil {
			t.Fatalf("verify %v: %v", c.Groups(), err)
		}
		if c.Version() != cert.Version2 || !slices.Equal(c.Networks(), nets) {
			t.Fatalf("cert: %v", c)
		}
	}
	want := []string{"dev", "eng", "laptops", "mg:member", "u:alice"}
	if !slices.Equal(op.Groups(), want) {
		t.Fatalf("operational groups = %v, want %v", op.Groups(), want)
	}
	if !slices.Equal(boot.Groups(), []string{"mg:bootstrap"}) || slices.Contains(boot.Groups(), GroupMember) {
		t.Fatalf("bootstrap groups = %v", boot.Groups())
	}
	if _, err := p.VerifyCertificate(t0.Add(33*time.Hour), op); err == nil {
		t.Fatal("expired operational certificate verified")
	}
}

func TestCertificateFromOtherCARejected(t *testing.T) {
	a, b := newCA(t), newCA(t)
	pub, _, _ := NewNebulaKey()
	c, err := b.Issue(HostCertRequest{Name: "x.acme.internal", Networks: nets, Groups: BootstrapGroups(), PublicKey: pub, Lifetime: time.Hour}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool(t, a).VerifyCertificate(t0, c); err == nil {
		t.Fatal("certificate of an untrusted CA verified")
	}
}

func TestIssueRefusesBeyondCA(t *testing.T) {
	ca, err := NewCA("short", 48*time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := NewNebulaKey()
	_, err = ca.Issue(HostCertRequest{Name: "x.acme.internal", Networks: nets, Groups: BootstrapGroups(), PublicKey: pub, Lifetime: 90 * 24 * time.Hour}, t0)
	if !errors.Is(err, ErrBeyondCA) {
		t.Fatalf("err = %v, want ErrBeyondCA", err)
	}
}

func TestIssueValidatesRequest(t *testing.T) {
	ca := newCA(t)
	pub, _, _ := NewNebulaKey()
	ok := HostCertRequest{Name: "x.acme.internal", Networks: nets, Groups: BootstrapGroups(), PublicKey: pub, Lifetime: time.Hour}
	bad := []func(r *HostCertRequest){
		func(r *HostCertRequest) { r.PublicKey = r.PublicKey[:31] },
		func(r *HostCertRequest) { r.Name = "" },
		func(r *HostCertRequest) { r.Networks = nil },
		func(r *HostCertRequest) { r.Lifetime = 0 },
	}
	for i, f := range bad {
		r := ok
		f(&r)
		if _, err := ca.Issue(r, t0); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("case %d: err = %v", i, err)
		}
	}
}

func TestReservedGroupsRefused(t *testing.T) {
	for _, g := range []string{"mg:member", "mg:bootstrap", "u:bob", "Dev", "-x", ""} {
		if _, err := OperationalGroups([]string{g}, nil, nil, ""); err == nil {
			t.Errorf("group %q accepted", g)
		}
	}
	if _, err := OperationalGroups(nil, nil, nil, "Bad Login"); err == nil {
		t.Error("invalid login accepted")
	}
	g, err := OperationalGroups(nil, nil, nil, "")
	if err != nil || !slices.Equal(g, []string{GroupMember}) {
		t.Errorf("service device groups = %v, %v", g, err)
	}
}

func TestCAPEMRoundTrip(t *testing.T) {
	ca := newCA(t)
	cp, kp, err := ca.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := LoadCA(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	other := newCA(t)
	_, kp2, _ := other.MarshalPEM()
	if _, err := LoadCA(cp, kp2); err == nil {
		t.Fatal("CA with a foreign key loaded")
	}
	pub, _, _ := NewNebulaKey()
	c, err := ca2.Issue(HostCertRequest{Name: "x.acme.internal", Networks: nets, Groups: BootstrapGroups(), PublicKey: pub, Lifetime: time.Hour}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool(t, ca).VerifyCertificate(t0, c); err != nil {
		t.Fatalf("certificate of the loaded CA: %v", err)
	}
}

func TestRenewalDue(t *testing.T) {
	now := time.Now()
	ca, err := NewCA("ca", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.Issue(HostCertRequest{Name: "h", Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.16/16")},
		PublicKey: pub, Lifetime: 8 * time.Minute}, now)
	if err != nil {
		t.Fatal(err)
	}
	// An 8-minute certificate (NotBefore 1 hour back) is due after 2 minutes, not at once.
	for _, tc := range []struct {
		at   time.Duration
		want bool
	}{{0, false}, {time.Minute, false}, {2*time.Minute + 2*time.Second, true}} {
		if got := RenewalDue(c, now.Add(tc.at), 0.25); got != tc.want {
			t.Errorf("at +%v: due = %v, want %v", tc.at, got, tc.want)
		}
	}
}
