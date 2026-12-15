package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestAgreement (F28 of plan 30, ADR-0043, question 148): with more nodes, the agent applies a new configuration
// only when a second node gives the same agreement hash; the blocklists of both apply. Without the agreement, the
// current configuration stays and the agent asks again later.
func TestAgreement(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	now := time.Now()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, Registry: reg,
		DeadMan: 300 * time.Millisecond, Now: func() time.Time { return now }})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	a.probe = func(context.Context, *client) error { return nil }
	c := a.newClient()
	a.peers = func(from string) []string { return []string{"n2", "n3"} }

	// The new configuration of n1: one more inbound rule.
	b := proto.Clone(a.currentBundle()).(*apiv1.ConfigBundle)
	cfg, err := nebulacfg.Parse(b.GetNebulaConfig())
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Firewall.Outbound[0]
	r.Host, r.Group = "", "web" // no inbound wildcard (S-334)
	cfg.Firewall.Inbound = append(cfg.Firewall.Inbound, r)
	if b.NebulaConfig, err = cfg.Marshal(); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b.NebulaConfig)
	b.ConfigHash, b.ConfigVersion = h[:], b.ConfigVersion+1
	// The same configuration on another node, with another local blocklist entry.
	const fp = "2222222222222222222222222222222222222222222222222222222222222222"
	same := proto.Clone(b).(*apiv1.ConfigBundle)
	scfg, _ := nebulacfg.Parse(same.GetNebulaConfig())
	scfg.PKI.Blocklist = append(scfg.PKI.Blocklist, fp)
	same.NebulaConfig, _ = scfg.Marshal()
	same.ConfigHash = []byte("hash of n3")
	// The old configuration (a node that is behind, or another rule).
	other := a.currentBundle()

	answers := map[string]*apiv1.ConfigBundle{"n2": other}
	a.peerBundle = func(_ context.Context, _ *client, node string) (*apiv1.ConfigBundle, error) {
		if r, ok := answers[node]; ok {
			return r, nil
		}
		return nil, errors.New("not reachable")
	}
	start, _ := a.gens.Current()
	if err := a.consider(ctx, c, b, "n1"); err != nil {
		t.Fatal(err)
	}
	if g, _ := a.gens.Current(); g != start {
		t.Fatal("applied without the agreement of a second node")
	}
	if a.pending == nil {
		t.Fatal("the bundle does not wait for an agreement")
	}
	wantMetrics(t, reg, "magrathea_agent_config_disagreements_total 1")

	// Before the retry time: no new question.
	asked := 0
	a.peerBundle = func(_ context.Context, _ *client, node string) (*apiv1.ConfigBundle, error) {
		asked++
		if r, ok := answers[node]; ok {
			return r, nil
		}
		return nil, errors.New("not reachable")
	}
	if err := a.retryPending(ctx, c); err != nil || asked != 0 {
		t.Fatalf("retry before the time: %v, %d questions", err, asked)
	}
	// n3 has the configuration now: the retry applies it, with the blocklist entry of n3.
	answers["n3"] = same
	now = now.Add(agreeRetry)
	if err := a.retryPending(ctx, c); err != nil {
		t.Fatal(err)
	}
	if g, _ := a.gens.Current(); g == start || a.pending != nil {
		t.Fatalf("not applied after the agreement of n3 (pending %v)", a.pending != nil)
	}
	got, _ := nebulacfg.Parse(a.currentBundle().GetNebulaConfig())
	if !strings.Contains(strings.Join(got.PKI.Blocklist, ","), fp) {
		t.Errorf("the blocklist entry of n3 is missing: %v", got.PKI.Blocklist)
	}

	// One node only: no agreement needed.
	a.peers = func(string) []string { return nil }
	b2 := proto.Clone(b).(*apiv1.ConfigBundle)
	b2.ConfigVersion++
	b2.ConfigHash = []byte("v+2")
	cur, _ := a.gens.Current()
	if err := a.consider(ctx, c, b2, "n1"); err != nil {
		t.Fatal(err)
	}
	if g, _ := a.gens.Current(); g == cur {
		t.Error("not applied in a network with one node")
	}
}

// TestAgreementOff: the switch of the admin comes only from the verified manifest (ADR-0043).
func TestAgreementOff(t *testing.T) {
	k, _, _ := sign.GenerateEd25519()
	for _, off := range []bool{false, true} {
		body, err := manifest.First(&signv1.Manifest{VersionFormat: 1, NetworkId: "net_x", ConfigAgreementOff: off,
			Nodes: []*signv1.ManifestNode{{Id: "nod_1", Name: "n1", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: k.Public().Key}}})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := sign.Sign(sign.PurposeManifest, body, k)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := manifest.New(signed, manifest.Fingerprint(signed))
		if err != nil {
			t.Fatal(err)
		}
		if got := (&Agent{chain: chain}).agreementOff(); got != off {
			t.Errorf("manifest with off=%v: agreementOff %v", off, got)
		}
	}
}
