package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"google.golang.org/protobuf/proto"
)

// TestBundleChecks (F28, F09 of plan 30; ADR-0043): the agent makes nebula.yml only from the allowed settings of a
// bundle, refuses an older configuration version, and takes the CA bundle from its verified manifest, not from
// the node.
func TestBundleChecks(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, Registry: reg,
		DeadMan: 300 * time.Millisecond})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	a.probe = func(context.Context, *client) error { return nil }
	c := a.newClient()
	variant := func(version uint64, yml string) *apiv1.ConfigBundle {
		b := proto.Clone(a.currentBundle()).(*apiv1.ConfigBundle)
		b.NebulaConfig = append(append([]byte{}, b.NebulaConfig...), []byte(yml)...)
		h := sha256.Sum256(append(b.NebulaConfig, byte(version)))
		b.ConfigHash, b.ConfigVersion = h[:], version
		return b
	}
	refused := 0
	var lastRefused []byte
	for _, tc := range []struct {
		name string
		b    *apiv1.ConfigBundle
	}{
		{"a Nebula key outside the allowlist", variant(a.currentBundle().GetConfigVersion()+1, "\nsshd:\n  enabled: true\n  listen: 0.0.0.0:2222\n")},
		{"an unknown key in a section", variant(a.currentBundle().GetConfigVersion()+1, "\nrelay:\n  am_relay: true\n")},
		{"a device as a lighthouse", lighthouseVariant(t, a, a.currentBundle().GetConfigVersion()+1)},
		{"an older configuration version", variant(a.currentBundle().GetConfigVersion()-1, "\n# older\n")},
	} {
		start, _ := a.gens.Current()
		if err := a.applyConfig(ctx, c, tc.b); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if g, _ := a.gens.Current(); g != start {
			t.Errorf("%s: applied (generation %d, was %d)", tc.name, g, start)
		}
		refused++
		lastRefused = tc.b.GetConfigHash()
		wantMetrics(t, reg, "magrathea_agent_bundles_refused_total "+strconv.Itoa(refused))
	}

	// After a refusal, the long-poll waits for another bundle than the refused one (no loop of refusals).
	if string(a.refusedHash) != string(lastRefused) {
		t.Error("the long-poll does not wait for another bundle than the refused one")
	}

	// A valid newer bundle with a CA bundle of the node that is not the one of the manifest: applied, with the CA
	// bundle of the manifest.
	good := variant(a.currentBundle().GetConfigVersion()+1, "\n# newer\n")
	good.CaBundle = []byte("-----BEGIN NEBULA CERTIFICATE-----\nnot the CA of the manifest\n-----END NEBULA CERTIFICATE-----\n")
	start, _ := a.gens.Current()
	if err := a.applyConfig(ctx, c, good); err != nil {
		t.Fatal(err)
	}
	if g, _ := a.gens.Current(); g == start {
		t.Fatal("the valid bundle is not applied")
	}
	if a.refusedHash != nil {
		t.Error("the mark of the refused bundle stays after a valid one")
	}
	ca, err := os.ReadFile(a.gens.CurrentPath("ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ca, a.chain.CABundlePEM()) {
		t.Errorf("ca.crt is not the CA bundle of the manifest:\n%s", ca)
	}
	yml, err := os.ReadFile(a.gens.CurrentPath("nebula.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(yml), "sshd") || strings.Contains(string(yml), "relay") {
		t.Errorf("nebula.yml:\n%s", yml)
	}
}

// lighthouseVariant is the current bundle with am_lighthouse on (a device must not be a lighthouse).
func lighthouseVariant(t *testing.T, a *Agent, version uint64) *apiv1.ConfigBundle {
	t.Helper()
	b := proto.Clone(a.currentBundle()).(*apiv1.ConfigBundle)
	yml := strings.Replace(string(b.NebulaConfig), "am_lighthouse: false", "am_lighthouse: true", 1)
	if yml == string(b.NebulaConfig) {
		t.Fatalf("no am_lighthouse in:\n%s", b.NebulaConfig)
	}
	b.NebulaConfig = []byte(yml)
	h := sha256.Sum256(b.NebulaConfig)
	b.ConfigHash, b.ConfigVersion = h[:], version
	return b
}
