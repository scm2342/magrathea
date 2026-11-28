package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestDescriptorEndpoints (F06 of plan 30, ADR-0043): the endpoints of the join descriptor are used only for a
// node of the current manifest, and only when the manifest lists them for that node.
func TestDescriptorEndpoints(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, UnderlayOnly: true})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	bases := func() map[string]bool {
		out := map[string]bool{}
		for _, tg := range a.targets() {
			out[tg.base] = true
		}
		return out
	}
	if len(a.state.Endpoints) == 0 || !bases()[a.state.Endpoints[0]] {
		t.Fatalf("the endpoint of the descriptor is not a target: %v %v", a.state.Endpoints, bases())
	}
	const stale = "https://198.51.100.9:4242"
	a.state.Endpoints = append(a.state.Endpoints, stale)
	if bases()[stale] {
		t.Error("an endpoint of the descriptor that the manifest does not list for its node")
	}
	a.state.NodeID = "nod_removed"
	for b := range bases() {
		for _, e := range a.state.Endpoints {
			if b == e && !manifestEndpoint(a, e) {
				t.Errorf("an endpoint of a node that is not in the manifest: %s", b)
			}
		}
	}
}

func manifestEndpoint(a *Agent, e string) bool {
	for _, n := range a.chain.Current().GetNodes() {
		for _, m := range n.GetApiEndpoints() {
			if m == e {
				return true
			}
		}
	}
	return false
}

// TestManifestFromSecondNode (F06): each manifestCheck, the agent also asks another node of the manifest for newer
// manifests; a manifest that does not verify changes nothing.
func TestManifestFromSecondNode(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, Now: func() time.Time { return now }})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	c := a.newClient()
	a.peers = func(string) []string { return []string{"n2", "n3"} }
	var asked []string
	var since []uint64
	forged := &signv1.Signed{Body: []byte("not a manifest")}
	a.peerManifests = func(_ context.Context, _ *client, node string, v uint64) ([]*signv1.Signed, *signv1.Signed, error) {
		asked, since = append(asked, node), append(since, v)
		if node == "n3" {
			return nil, nil, errors.New("not reachable")
		}
		return []*signv1.Signed{forged}, forged, nil
	}
	version := a.state.ManifestVersion
	// n2 gives no valid statement: the agent asks n3 too.
	a.checkManifests(ctx, c)
	if strings.Join(asked, " ") != "n2 n3" || since[0] != version {
		t.Fatalf("asked %v since %v", asked, since)
	}
	if a.state.ManifestVersion != version {
		t.Error("a manifest that does not verify was added")
	}
	a.checkManifests(ctx, c) // before the interval: no question
	if len(asked) != 2 {
		t.Errorf("asked again before the interval: %v", asked)
	}
	now = now.Add(manifestCheck)
	a.checkManifests(ctx, c) // from the next node in turn
	if strings.Join(asked, " ") != "n2 n3 n3 n2" {
		t.Errorf("asked %v", asked)
	}
}

// TestFreshnessStatement (F06, ADR-0043): the node signs the freshness statement of its manifest (one node: the
// only voter); the agent keeps its time. A statement older than 7 days: the agent asks each node.
func TestFreshnessStatement(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, Now: func() time.Time { return now }})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	c := a.newClient()
	deadline := time.Now().Add(30 * time.Second)
	for a.state.ManifestConfirmedMs == 0 && time.Now().Before(deadline) {
		a.manifestAt = time.Time{}
		a.checkManifests(ctx, c)
		time.Sleep(200 * time.Millisecond)
	}
	if a.state.ManifestConfirmedMs == 0 || a.state.ManifestConfirmedVersion != a.state.ManifestVersion {
		t.Fatalf("no freshness statement of the node for the manifest %d (%d)", a.state.ManifestVersion,
			a.state.ManifestConfirmedVersion)
	}
	if age := now.Sub(time.UnixMilli(a.state.ManifestConfirmedMs)); age < 0 || age > time.Hour {
		t.Errorf("statement of %v ago", age)
	}
	if st := a.Status(); st.GetManifestConfirmedMs() != a.state.ManifestConfirmedMs {
		t.Errorf("status %d", st.GetManifestConfirmedMs())
	}
	// Older than 7 days: each node.
	a.state.ManifestConfirmedMs = now.Add(-8 * 24 * time.Hour).UnixMilli()
	a.peers = func(string) []string { return []string{"n2", "n3"} }
	var asked []string
	a.peerManifests = func(_ context.Context, _ *client, node string, _ uint64) ([]*signv1.Signed, *signv1.Signed, error) {
		asked = append(asked, node)
		return nil, nil, nil
	}
	a.manifestAt = time.Time{}
	a.checkManifests(ctx, c)
	if len(asked) != 3 {
		t.Errorf("asked %v, want the node of the long-poll and both others", asked)
	}
}
