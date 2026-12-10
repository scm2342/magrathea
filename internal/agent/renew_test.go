package agent

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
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

// TestTargets (plans/23): the agent calls each server node of the manifest with its pin and node ID: the overlay
// addresses first, then the API endpoints, then the join descriptor; the node of the last success first.
func TestTargets(t *testing.T) {
	k1, _, _ := sign.GenerateEd25519()
	k2, _, _ := sign.GenerateEd25519()
	pin1, pin2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	body, err := manifest.First(&signv1.Manifest{VersionFormat: 1, NetworkId: "net_x", Nodes: []*signv1.ManifestNode{
		{Id: "nod_1", Name: "n1", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: k1.Public().Key, TlsSpkiHash: pin1,
			ApiEndpoints: []string{"https://n1.example:4242"}},
		{Id: "nod_2", Name: "n2", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: k2.Public().Key, TlsSpkiHash: pin2,
			ApiEndpoints: []string{"https://n2.example:5000"}}}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign.Sign(sign.PurposeManifest, body, k1, k2)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(signed, manifest.Fingerprint(signed))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	a := &Agent{chain: chain, gens: generation.Store{Base: dir}, state: &State{NodeID: "nod_1", APIPort: 4242,
		Endpoints: []string{"https://192.0.2.1:4242"}, Pins: [][]byte{pin1}}}
	raw, _ := proto.Marshal(&apiv1.ConfigBundle{ServerNodes: []*apiv1.ServerNodeAddress{{NodeId: "nod_1", Ip4: "10.87.0.1"},
		{NodeId: "nod_2", Ip4: "10.87.0.2"}}})
	if _, err := a.gens.Write(map[string][]byte{"bundle.pb": raw}); err != nil {
		t.Fatal(err)
	}
	list := func() []string {
		var out []string
		for _, x := range a.targets() {
			out = append(out, fmt.Sprintf("%s %s %x", x.base, x.node, x.pins[0][:1]))
		}
		return out
	}
	// The endpoint of the descriptor is not an API endpoint of nod_1 in the manifest: not a target (F06).
	want := []string{"https://10.87.0.1:4242 nod_1 01", "https://10.87.0.2:5000 nod_2 02", "https://n1.example:4242 nod_1 01",
		"https://n2.example:5000 nod_2 02"}
	if got := list(); !slices.Equal(got, want) {
		t.Fatalf("targets\n%q\nwant\n%q", got, want)
	}
	a.lastNode.Store("nod_2")
	want = []string{"https://10.87.0.2:5000 nod_2 02", "https://n2.example:5000 nod_2 02", "https://10.87.0.1:4242 nod_1 01",
		"https://n1.example:4242 nod_1 01"}
	if got := list(); !slices.Equal(got, want) {
		t.Fatalf("after a success at n2\n%q\nwant\n%q", got, want)
	}
	// An endpoint of the descriptor that the manifest lists: once (the same target).
	a.state.Endpoints = []string{"https://n1.example:4242"}
	if got := list(); !slices.Equal(got, want) {
		t.Fatalf("a listed endpoint of the descriptor\n%q\nwant\n%q", got, want)
	}
}

// downNebula is a Nebula whose control socket does not answer (it does not run).
type downNebula struct{}

func (downNebula) Reload() error                        { return errors.New("no nebula") }
func (downNebula) Hostmap() ([]nebulactl.Tunnel, error) { return nil, errors.New("no nebula") }
func (downNebula) CloseTunnel(string) error             { return errors.New("no nebula") }

// TestTargetsOverlayDown (the owner, 2026-12-10: each API call waited 5 s for the overlay address of a disconnected
// device): when the overlay can not work (the device is disconnected, or Nebula does not answer), the overlay
// addresses come last; the address that answered last comes first for a minute, then the order is as before.
func TestTargetsOverlayDown(t *testing.T) {
	k1, _, _ := sign.GenerateEd25519()
	pin := bytes.Repeat([]byte{1}, 32)
	body, err := manifest.First(&signv1.Manifest{VersionFormat: 1, NetworkId: "net_x", Nodes: []*signv1.ManifestNode{
		{Id: "nod_1", Name: "n1", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: k1.Public().Key, TlsSpkiHash: pin,
			ApiEndpoints: []string{"https://n1.example:4242"}}}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign.Sign(sign.PurposeManifest, body, k1)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(signed, manifest.Fingerprint(signed))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	now := time.Unix(1_800_000_000, 0)
	a := &Agent{chain: chain, gens: generation.Store{Base: dir}, state: &State{NodeID: "nod_1", APIPort: 4242},
		opt: Options{Dir: dir, Now: func() time.Time { return now }}, nebula: &fakeTunnels{}}
	raw, _ := proto.Marshal(&apiv1.ConfigBundle{ServerNodes: []*apiv1.ServerNodeAddress{{NodeId: "nod_1", Ip4: "10.87.0.1"}}})
	if _, err := a.gens.Write(map[string][]byte{"bundle.pb": raw}); err != nil {
		t.Fatal(err)
	}
	first := func() string { return a.targets()[0].base }
	if b := first(); b != "https://10.87.0.1:4242" {
		t.Fatalf("the overlay works: first %s", b)
	}
	a.nebula = downNebula{}
	if b := first(); b != "https://n1.example:4242" {
		t.Errorf("Nebula does not answer: first %s", b)
	}
	a.nebula = &fakeTunnels{}
	if err := os.WriteFile(filepath.Join(dir, disconnectedFile), []byte(`{"since_ms":1,"by":"alice"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b := first(); b != "https://n1.example:4242" {
		t.Errorf("disconnected: first %s", b)
	}
	if err := os.Remove(filepath.Join(dir, disconnectedFile)); err != nil {
		t.Fatal(err)
	}
	// The overlay is up, but the underlay answered last: the underlay first for a minute.
	a.answered("https://n1.example:4242")
	if b := first(); b != "https://n1.example:4242" {
		t.Errorf("the address that answered last: first %s", b)
	}
	now = now.Add(61 * time.Second)
	if b := first(); b != "https://10.87.0.1:4242" {
		t.Errorf("after a minute the overlay again: first %s", b)
	}
}

// TestTargetsOldVoterNotFirst (S-255, SR-2026-12-10): the address that answered last does not come first when its
// node is a recent old voter (ADR-0063: the old voters last); else the agent asks the old voter again for a minute.
func TestTargetsOldVoterNotFirst(t *testing.T) {
	k1, _, _ := sign.GenerateEd25519()
	k2, _, _ := sign.GenerateEd25519()
	pin := bytes.Repeat([]byte{1}, 32)
	body, err := manifest.First(&signv1.Manifest{VersionFormat: 1, NetworkId: "net_x", Nodes: []*signv1.ManifestNode{
		{Id: "nod_1", Name: "n1", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: k1.Public().Key, TlsSpkiHash: pin,
			ApiEndpoints: []string{"https://n1.example:4242"}},
		{Id: "nod_2", Name: "n2", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: k2.Public().Key, TlsSpkiHash: pin,
			ApiEndpoints: []string{"https://n2.example:4242"}}}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign.Sign(sign.PurposeManifest, body, k1, k2)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(signed, manifest.Fingerprint(signed))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	a := &Agent{chain: chain, gens: generation.Store{Base: t.TempDir()}, state: &State{NodeID: "nod_1", APIPort: 4242},
		opt: Options{Now: func() time.Time { return now }}, nebula: &fakeTunnels{}}
	a.answered("https://n1.example:4242")
	if b := a.targets()[0].base; b != "https://n1.example:4242" {
		t.Fatalf("the address that answered last: first %s", b)
	}
	a.oldVoters.Store("nod_1", now)
	if b := a.targets()[0].base; b != "https://n2.example:4242" {
		t.Errorf("the old voter answered last: first %s", b)
	}
}
