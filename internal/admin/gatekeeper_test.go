package admin

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
)

// staleNode is a false other node: it answers ListVerdicts with the verdicts of list (and nothing else).
type staleNode struct {
	apiv1connect.GatekeeperServiceClient
	list []*apiv1.VerdictRecord
}

func (s *staleNode) ListVerdicts(context.Context, *connect.Request[apiv1.ListVerdictsRequest]) (*connect.Response[apiv1.ListVerdictsResponse], error) {
	return connect.NewResponse(&apiv1.ListVerdictsResponse{Verdicts: s.list}), nil
}

// TestGatekeeperClient (plan 79 §4.3, §4.13, G-12): the client of a gatekeeper token sends a batch with a rising time,
// reads its verdicts, its scope and the chain file, and reports a difference when another node does not have the
// verdicts of a batch that the first node answered as applied.
func TestGatekeeperClient(t *testing.T) {
	n := ownerNode(t, nil)
	alice := n.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	invite(t, alice, "bob")
	bob, err := alice.Device(ctx, "bob-pc")
	if err != nil {
		t.Fatal(err)
	}
	seed, pub, err := NewMachineSeed()
	if err != nil {
		t.Fatal(err)
	}
	gid, _ := alice.NewID(ids.Group)
	gk, _ := alice.NewID(ids.Gatekeeper)
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "managed"}),
		Op(&raftv1.SetDeviceGroups{DeviceId: bob.GetId(), GroupIds: []string{gid}}),
		Op(&raftv1.CreateGatekeeper{Id: gk, Name: "wonko", PublicKey: pub, Settings: &raftv1.GatekeeperSettings{
			ScopeKind: "group", ScopeId: gid, Mode: "verdict", ExpiresMs: time.Now().Add(24 * time.Hour).UnixMilli()}})); err != nil {
		t.Fatal(err)
	}
	sd, err := joindesc.Parse(n.joinText)
	if err != nil {
		t.Fatal(err)
	}
	d := &signv1.Descriptor{}
	if err := proto.Unmarshal(sd.GetBody().GetBody(), d); err != nil {
		t.Fatal(err)
	}
	fp, _ := hex.DecodeString(n.fingerprint)
	text, err := EncodeGatekeeperToken(&apiv1.GatekeeperToken{Version: 1, NetworkId: alice.NetworkID(), NetworkFingerprint: fp,
		GatekeeperId: gk, Seed: seed, Targets: []*apiv1.ProposerTarget{{NodeId: d.GetIssuerNodeId(),
			Base: d.GetEndpoints()[0], Pins: d.GetPins()}}})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseGatekeeperToken(text)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGatekeeperClient(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	restrict := &signv1.GatekeeperVerdict{DeviceId: bob.GetId(), State: "restrict", Reason: "no-agent", Text: "The agent is missing."}
	res, err := g.Send(ctx, []*signv1.GatekeeperVerdict{restrict})
	if err != nil || len(res) != 1 || res[0].Results[0].GetResult() != "applied" || res[0].Checked != "" {
		t.Fatalf("Send: %+v %v", res, err)
	}
	// A second batch in the same millisecond gets a later time.
	fixed := time.UnixMilli(res[0].TimeMs)
	g.Now = func() time.Time { return fixed }
	res2, err := g.Send(ctx, []*signv1.GatekeeperVerdict{restrict})
	if err != nil || res2[0].TimeMs != res[0].TimeMs+1 || res2[0].Results[0].GetResult() != "unchanged" {
		t.Fatalf("the second batch: %+v %v", res2, err)
	}
	g.Now = time.Now
	vs, err := g.Verdicts(ctx, nil)
	if err != nil || len(vs.GetVerdicts()) != 1 || !vs.GetVerdicts()[0].GetCause() {
		t.Fatalf("Verdicts: %v %v", vs, err)
	}
	scope, err := g.Scope(ctx)
	if err != nil || len(scope) != 1 || scope[0].GetName() != "bob-pc" {
		t.Fatalf("Scope: %v %v", scope, err)
	}
	chain, err := g.ChainFile(ctx)
	if raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(chain))); err != nil || derr != nil ||
		proto.Unmarshal(raw, &signv1.ManifestChain{}) != nil {
		t.Fatalf("ChainFile: %v %v", err, derr)
	}
	// A time of the client far behind the state: the refusal has the time of the state.
	g.Now = func() time.Time { return fixed.Add(-time.Hour) }
	if _, err := g.sendBatch(ctx, fixed.Add(-time.Hour).UnixMilli(), []*signv1.GatekeeperVerdict{restrict}); err == nil ||
		!strings.Contains(err.Error(), "the time of the state: ") {
		t.Fatalf("a refusal by the time: %v", err)
	}
	g.Now = time.Now
	// The check on another node: a node without the verdicts of the batch is a difference; with them, none.
	other := &apiv1.ProposerTarget{NodeId: "nod_other", Base: "https://other.invalid", Pins: d.GetPins()}
	stale := &staleNode{}
	orig := g.service
	g.service = func(t *apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient {
		if t.GetNodeId() == other.GetNodeId() {
			return stale
		}
		return orig(t)
	}
	g.targets = append(g.targets, other)
	g.CheckWait = time.Second
	ok := &signv1.GatekeeperVerdict{DeviceId: bob.GetId(), State: "ok"}
	res3, err := g.Send(ctx, []*signv1.GatekeeperVerdict{ok})
	if err != nil || res3[0].Checked != "nod_other" || len(res3[0].Differences) != 1 ||
		!strings.Contains(res3[0].Differences[0], "no verdict of this batch") {
		t.Fatalf("the check of a false applied: %+v %v", res3, err)
	}
	stale.list = []*apiv1.VerdictRecord{{DeviceId: bob.GetId(), State: "ok", TimeMs: res3[0].TimeMs + 1}}
	g.Now = func() time.Time { return time.UnixMilli(res3[0].TimeMs) }
	res4, err := g.Send(ctx, []*signv1.GatekeeperVerdict{ok})
	if err != nil || len(res4[0].Differences) != 0 {
		t.Fatalf("the check with the verdicts: %+v %v", res4, err)
	}
}

// TestSplitVerdicts: a long list goes into batches of at most 1000 entries and 256 KiB.
func TestSplitVerdicts(t *testing.T) {
	var list []*signv1.GatekeeperVerdict
	for range 2500 {
		list = append(list, &signv1.GatekeeperVerdict{DeviceId: "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", State: "ok"})
	}
	if parts := splitVerdicts(list); len(parts) != 3 || len(parts[0]) != 1000 || len(parts[2]) != 500 {
		t.Errorf("by the count: %d parts", len(parts))
	}
	list = list[:1000]
	for _, v := range list {
		v.State, v.Reason, v.Text = "restrict", "no-agent", strings.Repeat("é", 200)
	}
	for _, p := range splitVerdicts(list) {
		b, _ := proto.Marshal(&signv1.GatekeeperVerdictBatch{Version: 1, NetworkId: "net_01ARZ3NDEKTSV4RRFFQ69G5FAV",
			GatekeeperId: "gtk_01ARZ3NDEKTSV4RRFFQ69G5FAV", TimeMs: 1 << 50, Verdicts: p})
		if len(b) > 256<<10 {
			t.Errorf("a batch of %d bytes", len(b))
		}
	}
}

// TestGatekeeperCheckRecorded: the check on another node covers each result that leaves a verdict in the state, also
// held (the brake): without it, a false node could answer "held" and not submit the batch.
func TestGatekeeperCheckRecorded(t *testing.T) {
	stale := &staleNode{}
	g := &GatekeeperClient{Now: time.Now, CheckWait: 0,
		targets: []*apiv1.ProposerTarget{{NodeId: "nod_first"}, {NodeId: "nod_other"}},
		service: func(*apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient { return stale }}
	const dev = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	list := []*signv1.GatekeeperVerdict{{DeviceId: dev, State: "restrict", Reason: "no-agent"}}
	for result, want := range map[string]int{"applied": 1, "unchanged": 1, "recorded": 1, "held": 1, "last-owner": 1,
		"outside-scope": 1, "carries-traffic": 1, "superseded": 1, "unknown-device": 0, "invalid-reason": 0} {
		res := &BatchResult{TimeMs: 1000, Node: "nod_first", Results: []*apiv1.VerdictResult{{DeviceId: dev, Result: result}}}
		if err := g.check(context.Background(), res, list); err != nil || len(res.Differences) != want {
			t.Errorf("%s: %q %v, want %d differences", result, res.Differences, err, want)
		}
	}
}
