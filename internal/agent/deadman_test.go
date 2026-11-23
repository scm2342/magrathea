package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"google.golang.org/protobuf/proto"
)

// TestDeadManRollback: a new configuration that fails the dead-man check is replaced by the previous generation,
// marked as failed and not applied again (plans/18, 08 G7).
func TestDeadManRollback(t *testing.T) {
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
	healthy := false
	probes := 0
	a.probe = func(context.Context, *client) error {
		probes++
		if healthy {
			return nil
		}
		return errors.New("no tunnel to a lighthouse")
	}
	variant := func(comment string) *apiv1.ConfigBundle {
		b := proto.Clone(a.currentBundle()).(*apiv1.ConfigBundle)
		b.NebulaConfig = append(b.NebulaConfig, []byte("\n# "+comment+"\n")...)
		h := sha256.Sum256(b.NebulaConfig)
		b.ConfigHash, b.ConfigVersion = h[:], b.ConfigVersion+1
		return b
	}
	start, _ := a.gens.Current()
	c := a.newClient()

	bad := variant("bad")
	if err := a.applyConfig(ctx, c, bad); err != nil {
		t.Fatal(err)
	}
	if g, _ := a.gens.Current(); g != start || probes == 0 {
		t.Fatalf("generation %d after the failed check, want %d (probes %d)", g, start, probes)
	}
	if a.state.FailedConfigHash == "" {
		t.Error("the failed configuration is not marked")
	}
	wantMetrics(t, reg, "magrathea_agent_rollbacks_total 1")
	// The same configuration again: not applied.
	probes = 0
	if err := a.applyConfig(ctx, c, bad); err != nil || probes != 0 {
		t.Errorf("failed configuration applied again: %v, %d probes", err, probes)
	}
	if g, _ := a.gens.Current(); g != start {
		t.Errorf("generation %d", g)
	}
	// The long-poll waits for another configuration than the failed one: the node answers with its own, which is
	// the current one; no new generation.
	if err := a.Step(ctx, c, 300*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if g, _ := a.gens.Current(); g != start {
		t.Errorf("generation %d after a step", g)
	}
	// A newer configuration that works: applied, the mark is removed.
	healthy = true
	good := variant("good")
	if err := a.applyConfig(ctx, c, good); err != nil {
		t.Fatal(err)
	}
	if g, _ := a.gens.Current(); g == start || a.state.FailedConfigHash != "" {
		t.Errorf("good configuration: generation %d, failed %q", g, a.state.FailedConfigHash)
	}
}
