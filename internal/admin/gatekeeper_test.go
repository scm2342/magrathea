package admin

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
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
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/deviceproof"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// staleNode is another node of the token: it answers ListVerdicts with the verdicts of list, ListScope with the devices
// of scope and GetGatekeeper with the last time.
type staleNode struct {
	apiv1connect.GatekeeperServiceClient
	list  []*apiv1.VerdictRecord
	scope []*apiv1.ScopeDevice
	last  int64
}

func (s *staleNode) GetGatekeeper(context.Context, *connect.Request[apiv1.GetGatekeeperRequest]) (*connect.Response[apiv1.GetGatekeeperResponse], error) {
	return connect.NewResponse(&apiv1.GetGatekeeperResponse{LastTimeMs: s.last}), nil
}

func (s *staleNode) ListScope(context.Context, *connect.Request[apiv1.ListScopeRequest]) (*connect.Response[apiv1.ListScopeResponse], error) {
	return connect.NewResponse(&apiv1.ListScopeResponse{Devices: s.scope}), nil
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
	stale.list = []*apiv1.VerdictRecord{{DeviceId: bob.GetId(), State: "ok", Result: "unchanged",
		TimeMs: res3[0].TimeMs + 1}}
	stale.last = res3[0].TimeMs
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

// answerNode is a first node that answers SetVerdicts with results and does not submit the batch.
type answerNode struct {
	staleNode
	results []*apiv1.VerdictResult
}

func (n *answerNode) SetVerdicts(context.Context, *connect.Request[apiv1.SetVerdictsRequest]) (*connect.Response[apiv1.SetVerdictsResponse], error) {
	return connect.NewResponse(&apiv1.SetVerdictsResponse{Results: n.results}), nil
}

// TestGatekeeperCheck (S-670): no answer of the first node skips the check on another node. An answer that does not fit
// the batch is an error. Each other result is compared with the other node: the verdict, its result, and for
// unknown-device also the scope.
func TestGatekeeperCheck(t *testing.T) {
	const dev, second = "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV", "dev_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	now := time.UnixMilli(1_800_000_000_000)
	_, priv, _ := ed25519.GenerateKey(nil)
	restrict := &signv1.GatekeeperVerdict{DeviceId: dev, State: "restrict", Reason: "no-agent"}
	result := func(pairs ...string) (out []*apiv1.VerdictResult) {
		for i := 0; i < len(pairs); i += 2 {
			out = append(out, &apiv1.VerdictResult{DeviceId: pairs[i], Result: pairs[i+1]})
		}
		return out
	}
	record := func(result string, after int64) []*apiv1.VerdictRecord {
		return []*apiv1.VerdictRecord{{DeviceId: dev, State: "restrict", Reason: "no-agent", Result: result,
			TimeMs: now.UnixMilli() + after}}
	}
	for _, c := range []struct {
		name    string
		results []*apiv1.VerdictResult
		other   *staleNode
		list    []*signv1.GatekeeperVerdict // nil: restrict
		err     string                      // in the error
		diff    string                      // in the one difference ("": none)
	}{
		{name: "no results", other: &staleNode{}, err: "0 results for 1 entries"},
		{name: "too many results", results: result(dev, "applied", second, "applied"), other: &staleNode{}, err: "2 results"},
		{name: "another device", results: result(second, "applied"), other: &staleNode{}, err: "is for the device"},
		{name: "an unknown result", results: result(dev, "ok\x1b[2J"), other: &staleNode{}, err: `"ok\x1b[2J"`},
		{name: "a wrong form that is not wrong", results: result(dev, "invalid-reason"), other: &staleNode{}, err: "invalid-reason"},
		{name: "a wrong form with another result", results: result(dev, "applied"), other: &staleNode{},
			list: []*signv1.GatekeeperVerdict{{DeviceId: dev, State: "restrict"}}, err: "applied"},
		{name: "a wrong form", results: result(dev, "invalid-reason"), other: &staleNode{},
			list: []*signv1.GatekeeperVerdict{{DeviceId: dev, State: "restrict"}}},
		{name: "unknown, and the other node has it in the scope", results: result(dev, "unknown-device"),
			other: &staleNode{scope: []*apiv1.ScopeDevice{{DeviceId: dev}}}, diff: "knows the device"},
		{name: "unknown, and the other node has an old verdict", results: result(dev, "unknown-device"),
			other: &staleNode{list: record("applied", -5)}, diff: "knows the device"},
		{name: "unknown on both", results: result(dev, "unknown-device"),
			other: &staleNode{scope: []*apiv1.ScopeDevice{{DeviceId: second}}}},
		{name: "applied, but the other node holds it", results: result(dev, "applied"), other: &staleNode{list: record("held", 0)},
			diff: "has the result held"},
		{name: "the same result", results: result(dev, "held"), other: &staleNode{list: record("held", 0)}},
		{name: "a later batch on the other node", results: result(dev, "applied"), other: &staleNode{list: record("unchanged", 9)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			list := c.list
			if list == nil {
				list = []*signv1.GatekeeperVerdict{restrict}
			}
			first := &answerNode{results: c.results}
			g := &GatekeeperClient{tok: &apiv1.GatekeeperToken{NetworkId: "net_x", GatekeeperId: "gtk_x"},
				signer: sign.NewEd25519Signer(priv), Now: func() time.Time { return now },
				targets: []*apiv1.ProposerTarget{{NodeId: "nod_first"}, {NodeId: "nod_other"}},
				service: func(t *apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient {
					if t.GetNodeId() == "nod_other" {
						return c.other
					}
					return first
				}}
			res, err := g.Send(context.Background(), list)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || !strings.Contains(err.Error(), "nod_first") {
					t.Fatalf("the error %v, want %q and the node", err, c.err)
				}
				return
			}
			if err != nil || len(res) != 1 || res[0].Checked != "nod_other" {
				t.Fatalf("Send: %+v %v", res, err)
			}
			if d := res[0].Differences; (c.diff == "") != (len(d) == 0) || c.diff != "" && !strings.Contains(d[0], c.diff) {
				t.Errorf("the differences %q, want %q", d, c.diff)
			}
		})
	}
	// Each result that leaves a verdict needs the verdict on the other node.
	for _, r := range entryResults {
		g := &GatekeeperClient{Now: time.Now, targets: []*apiv1.ProposerTarget{{NodeId: "nod_first"}, {NodeId: "nod_other"}},
			service: func(*apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient { return &staleNode{} }}
		res := &BatchResult{TimeMs: now.UnixMilli(), Node: "nod_first", Results: result(dev, r)}
		err := g.check(context.Background(), res, []*signv1.GatekeeperVerdict{restrict})
		if want := r != "unknown-device"; err != nil || (len(res.Differences) == 1) != want {
			t.Errorf("%s: %q %v", r, res.Differences, err)
		}
	}
}

// timeNode answers GetGatekeeper with a last time and records each signed batch.
type timeNode struct {
	apiv1connect.GatekeeperServiceClient
	last    int64
	down    bool
	batches []*signv1.GatekeeperVerdictBatch
}

func (n *timeNode) GetGatekeeper(context.Context, *connect.Request[apiv1.GetGatekeeperRequest]) (*connect.Response[apiv1.GetGatekeeperResponse], error) {
	if n.down {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("down"))
	}
	return connect.NewResponse(&apiv1.GetGatekeeperResponse{LastTimeMs: n.last}), nil
}

func (n *timeNode) SetVerdicts(_ context.Context, r *connect.Request[apiv1.SetVerdictsRequest]) (*connect.Response[apiv1.SetVerdictsResponse], error) {
	b := &signv1.GatekeeperVerdictBatch{}
	if err := proto.Unmarshal(r.Msg.GetBatch().GetBody(), b); err != nil {
		return nil, err
	}
	n.batches = append(n.batches, b)
	return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("refused"))
}

// TestGatekeeperFutureTime (S-666): a server node that gives a last time far after the clock of the client gets no
// signed batch: it could keep the batch and submit it later, or lock the gatekeeper until this time. The error names
// the node and the two times. The time of a batch comes from the lower time of two nodes.
func TestGatekeeperFutureTime(t *testing.T) {
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	ahead := now.Add(30 * 24 * time.Hour).UnixMilli()
	_, priv, _ := ed25519.GenerateKey(nil)
	many := make([]*signv1.GatekeeperVerdict, 2500) // 3 batches
	for i := range many {
		many[i] = &signv1.GatekeeperVerdict{DeviceId: fmt.Sprintf("dev_%d", i), State: "ok"}
	}
	limit := now.Add(gatekeeperClockTolerance).UnixMilli()
	for _, c := range []struct {
		name          string
		first, second *timeNode // second nil: the token has one node
		list          []*signv1.GatekeeperVerdict
		refused       string // the node in the error ("": the batch is signed)
		time          int64  // the time of the signed batch
	}{
		{"one node, far ahead", &timeNode{last: ahead}, nil, many[:1], "nod_first", 0},
		{"the first node far ahead", &timeNode{last: ahead}, &timeNode{last: 5}, many[:1], "nod_first", 0},
		{"the second node far ahead", &timeNode{last: 5}, &timeNode{last: ahead}, many[:1], "nod_second", 0},
		{"the largest time", &timeNode{last: int64(^uint64(0) >> 1)}, nil, many[:1], "nod_first", 0},
		{"the last time of the tolerance", &timeNode{last: limit - 1}, nil, many[:1], "", limit},
		{"three batches go over the tolerance", &timeNode{last: limit - 1}, nil, many, "nod_first", 0},
		{"the lower time of two nodes", &timeNode{last: limit - 1}, &timeNode{last: 5}, many[:1], "", now.UnixMilli()},
		{"the second node is down", &timeNode{last: 5}, &timeNode{down: true}, many[:1], "", now.UnixMilli()},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := &GatekeeperClient{tok: &apiv1.GatekeeperToken{NetworkId: "net_x", GatekeeperId: "gtk_x"},
				signer: sign.NewEd25519Signer(priv), Now: func() time.Time { return now },
				targets: []*apiv1.ProposerTarget{{NodeId: "nod_first"}}}
			if c.second != nil {
				g.targets = append(g.targets, &apiv1.ProposerTarget{NodeId: "nod_second"})
			}
			g.service = func(t *apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient {
				if t.GetNodeId() == "nod_second" {
					return c.second
				}
				return c.first
			}
			_, err := g.Send(context.Background(), c.list)
			if err == nil {
				t.Fatal("no error")
			}
			if c.refused != "" {
				if len(c.first.batches) != 0 {
					t.Errorf("signed a batch with the time %d", c.first.batches[0].GetTimeMs())
				}
				for _, want := range []string{c.refused, "2027-01-02T10:00:00Z"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("the error %q has no %q", err, want)
					}
				}
				return
			}
			if len(c.first.batches) != 1 || c.first.batches[0].GetTimeMs() != c.time {
				t.Errorf("the batches %v, want one with the time %d (%v)", c.first.batches, c.time, err)
			}
		})
	}
}

// chainNode answers GetChain with a chain.
type chainNode struct {
	apiv1connect.GatekeeperServiceClient
	chain []*signv1.Signed
}

func (n *chainNode) GetChain(context.Context, *connect.Request[apiv1.GetChainRequest]) (*connect.Response[apiv1.GetChainResponse], error) {
	return connect.NewResponse(&apiv1.GetChainResponse{Chain: &signv1.ManifestChain{Manifests: n.chain}}), nil
}

// TestGatekeeperShorterChain (S-676): the client refuses a chain of a server node that is shorter than the chain that it
// knows, and a chain that does not lead to the pin.
func TestGatekeeperShorterChain(t *testing.T) {
	long := signedtest.LongerManifests()
	known, err := signed.ChainFile(long)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := hex.DecodeString(signed.TestNetwork)
	n := &chainNode{}
	g := &GatekeeperClient{tok: &apiv1.GatekeeperToken{NetworkFingerprint: fp}, known: known,
		targets: []*apiv1.ProposerTarget{{NodeId: "nod_first"}},
		service: func(*apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient { return n }}
	for name, c := range map[string]struct {
		chain []*signv1.Signed
		want  deviceproof.Reason
	}{"the same": {long, ""}, "shorter": {long[:1], deviceproof.ReasonShorterChain},
		"without the start": {long[1:], deviceproof.ReasonBadChain}, "empty": {nil, deviceproof.ReasonBadChain}} {
		n.chain = c.chain
		b, err := g.ChainFile(context.Background())
		if deviceproof.ReasonOf(err) != c.want || (err == nil) != (len(b) > 0) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}
