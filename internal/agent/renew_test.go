package agent

import (
	"net/netip"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestRenewalSpread: the renewal of a certificate is between 1/4 - renewalSpread and 1/4 of its lifetime (never
// later: 08 G4), the same at each check, and different for each certificate (plans/18).
func TestRenewalSpread(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	ca, err := pki.NewCA("ca", 365*24*time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	const life = 100 * time.Hour
	at := map[time.Duration]bool{}
	for i := 0; i < 50; i++ {
		pub, _, _ := pki.NewNebulaKey()
		c, err := ca.Issue(pki.HostCertRequest{Name: "h", Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/16")},
			PublicKey: pub, Lifetime: life}, t0)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := c.MarshalPEM()
		// The first due time, in steps of 6 minutes.
		var first time.Duration
		for d := time.Duration(0); d <= life/2; d += 6 * time.Minute {
			if due(p, t0.Add(d), 0.25) {
				first = d
				break
			}
		}
		lo, hi := time.Duration(float64(life)*(0.25-renewalSpread)), time.Duration(float64(life)*0.25)+6*time.Minute
		if first <= lo || first > hi {
			t.Fatalf("certificate %d due after %v, want in (%v, %v]", i, first, lo, hi)
		}
		if !due(p, t0.Add(first+time.Hour), 0.25) {
			t.Fatal("not due after the first due time")
		}
		at[first] = true
	}
	if len(at) < 10 {
		t.Errorf("only %d different renewal times for 50 certificates", len(at))
	}
}

// TestPollWait: the long-poll ends before the next renewal time, so that it does not delay a renewal (08 G4).
func TestPollWait(t *testing.T) {
	t0 := time.Now()
	ca, err := pki.NewCA("ca", 365*24*time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(life time.Duration) []byte {
		pub, _, _ := pki.NewNebulaKey()
		c, err := ca.Issue(pki.HostCertRequest{Name: "h", Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/16")},
			PublicKey: pub, Lifetime: life}, t0)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := c.MarshalPEM()
		return p
	}
	dir := t.TempDir()
	a := New(Options{Dir: dir})
	if w := a.pollWait(t0); w != maxPoll {
		t.Errorf("no certificates: %v", w)
	}
	op := issue(4 * time.Minute) // renewal after 48 s to 60 s
	if _, err := a.gens.Write(map[string][]byte{"operational.crt": op, "bootstrap.crt": issue(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rt, _ := renewalTime(op, 0.25)
	if w := a.pollWait(t0); w > rt.Sub(t0)+time.Second || w < 47*time.Second {
		t.Errorf("wait %v, renewal in %v", w, rt.Sub(t0))
	}
	// After the renewal time (the renewal failed or the device is not active): the next time, at least minPoll.
	if w := a.pollWait(rt.Add(time.Second)); w <= minPoll || w > maxPoll {
		t.Errorf("wait after the renewal time: %v (the fallback time is next)", w)
	}
	if w := a.pollWait(t0.Add(4*time.Minute - bootstrapMargin - time.Second)); w != minPoll {
		t.Errorf("wait before the fallback: %v, want %v", w, minPoll)
	}
	if w := a.pollWait(t0.Add(time.Hour)); w != maxPoll {
		t.Errorf("all times in the past: %v", w)
	}
}

// TestFallbackMargin: the node calculates the lifetime with the margin of the agent (plans/08 G4).
func TestFallbackMargin(t *testing.T) {
	if bootstrapMargin != pki.FallbackMargin {
		t.Errorf("bootstrapMargin %v, pki.FallbackMargin %v", bootstrapMargin, pki.FallbackMargin)
	}
}

// TestIssuerRemoved (plans/23): a certificate whose CA is not in the current manifest (a removed node) is due now.
func TestIssuerRemoved(t *testing.T) {
	t0 := time.Now()
	kept, _ := pki.NewCA("n1", 365*24*time.Hour, t0)
	gone, _ := pki.NewCA("n2", 365*24*time.Hour, t0)
	keptPEM, _, err := kept.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	key, _, _ := sign.GenerateEd25519()
	body, err := manifest.First(&signv1.Manifest{VersionFormat: 1, NetworkId: "net_x", Nodes: []*signv1.ManifestNode{{
		Id: "nod_1", Name: "n1", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: key.Public().Key, CaCertificate: keptPEM}}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign.Sign(sign.PurposeManifest, body, key)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(signed, manifest.Fingerprint(signed))
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{chain: chain}
	issue := func(ca *pki.CA) []byte {
		pub, _, _ := pki.NewNebulaKey()
		c, err := ca.Issue(pki.HostCertRequest{Name: "h", Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/16")},
			PublicKey: pub, Lifetime: time.Hour}, t0)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := c.MarshalPEM()
		return p
	}
	if a.issuerRemoved(issue(kept)) {
		t.Error("a certificate of a CA in the manifest is due")
	}
	if !a.issuerRemoved(issue(gone)) {
		t.Error("a certificate of a removed CA is not due")
	}
	if a.issuerRemoved(nil) {
		t.Error("no certificate: issuerRemoved")
	}
}
