package pki

import (
	"testing"
	"time"
)

// TestCheckIssued (S-622): a renewed certificate is taken only when it is for the own key, a trusted CA signed it and
// it is valid now.
func TestCheckIssued(t *testing.T) {
	a, b := newCA(t), newCA(t)
	pub, _, _ := NewNebulaKey()
	other, _, _ := NewNebulaKey()
	bundle, err := a.Cert.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	issue := func(ca *CA, key []byte, life time.Duration) []byte {
		t.Helper()
		c, err := ca.Issue(HostCertRequest{Name: "x.acme.internal", Networks: nets, Groups: BootstrapGroups(),
			PublicKey: key, Lifetime: life}, t0)
		if err != nil {
			t.Fatal(err)
		}
		p, err := c.MarshalPEM()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := issue(a, pub, time.Hour)
	if err := CheckIssued(good, pub, bundle, t0); err != nil {
		t.Fatalf("a good certificate: %v", err)
	}
	for name, tc := range map[string]struct {
		crt []byte
		now time.Time
	}{
		"garbage":   {[]byte("no PEM"), t0},
		"other key": {issue(a, other, time.Hour), t0},
		"other CA":  {issue(b, pub, time.Hour), t0},
		"expired":   {good, t0.Add(2 * time.Hour)},
	} {
		if err := CheckIssued(tc.crt, pub, bundle, tc.now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckIssued(good, pub, []byte("no PEM"), t0); err == nil {
		t.Error("a bad CA bundle: accepted")
	}
}
