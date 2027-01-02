package admin

// The client of a gatekeeper (release 0.60, plan 79 §4.13): signed requests with the key of the token MGK1:… to the
// GatekeeperService. A batch of verdicts has the clock of the client as its time, at least 1 ms after the time of the
// last batch; when a server node gives a last time far after this clock, the client signs nothing (S-666). After a
// batch, the client reads the verdicts from another server node of the token and reports each difference (G-12): a
// false node can answer "applied" and not submit the batch.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
)

// The environment variables of the gatekeeper token: the file first.
const (
	EnvGatekeeperTokenFile = "MAGRATHEA_GATEKEEPER_TOKEN_FILE"
	EnvGatekeeperToken     = "MAGRATHEA_GATEKEEPER_TOKEN"
)

// GatekeeperTokenText reads the text of a gatekeeper token: the file (when not empty), else the environment.
func GatekeeperTokenText(file string) (string, error) {
	if file == "" {
		file = os.Getenv(EnvGatekeeperTokenFile)
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("admin: the gatekeeper token: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if t := os.Getenv(EnvGatekeeperToken); t != "" {
		return strings.TrimSpace(t), nil
	}
	return "", fmt.Errorf("admin: no gatekeeper token: give -token-file, %s or %s", EnvGatekeeperTokenFile,
		EnvGatekeeperToken)
}

// GatekeeperClient is the client of the gatekeeper of a token.
type GatekeeperClient struct {
	tok     *apiv1.GatekeeperToken
	signer  sign.Signer
	targets []*apiv1.ProposerTarget
	Now     func() time.Time
	// CheckWait is the longest wait for the verdicts of a batch on the other node (the replication).
	CheckWait time.Duration
	// service is the GatekeeperService of a target (a test replaces it).
	service func(t *apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient
}

// NewGatekeeperClient is a client of the gatekeeper of the token: it checks the manifest chain from the fingerprint of
// the token first, and then uses only the server nodes of the current manifest.
func NewGatekeeperClient(ctx context.Context, tok *apiv1.GatekeeperToken) (*GatekeeperClient, error) {
	targets, err := verifiedTargets(ctx, tok.GetNetworkId(), tok.GetNetworkFingerprint(), tok.GetTargets())
	if err != nil {
		return nil, err
	}
	g := &GatekeeperClient{tok: tok, signer: sign.NewEd25519Signer(ed25519.NewKeyFromSeed(tok.GetSeed())),
		targets: targets, Now: time.Now, CheckWait: 30 * time.Second}
	g.service = func(t *apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient {
		return apiv1connect.NewGatekeeperServiceClient(apiclient.New(t.GetPins(), g.signer, t.GetNodeId()), t.GetBase(),
			serverOpts)
	}
	return g, nil
}

// ID is the ID of the gatekeeper.
func (g *GatekeeperClient) ID() string { return g.tok.GetGatekeeperId() }

// Pin is the network fingerprint of the token (64 hex digits): the pin of a verifier of a proof of the device ID.
func (g *GatekeeperClient) Pin() string { return hex.EncodeToString(g.tok.GetNetworkFingerprint()) }

// call runs fn on the first target that answers (in the order of the token); it returns the node.
func (g *GatekeeperClient) call(fn func(apiv1connect.GatekeeperServiceClient) error) (string, error) {
	var err error
	for _, t := range g.targets {
		if err = fn(g.service(t)); err == nil || connect.CodeOf(err) != connect.CodeUnavailable {
			return t.GetNodeId(), err
		}
	}
	return "", err
}

// Info is GetGatekeeper.
func (g *GatekeeperClient) Info(ctx context.Context) (*apiv1.GetGatekeeperResponse, error) {
	var out *apiv1.GetGatekeeperResponse
	_, err := g.call(func(c apiv1connect.GatekeeperServiceClient) error {
		r, err := c.GetGatekeeper(ctx, connect.NewRequest(&apiv1.GetGatekeeperRequest{}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

// Verdicts is ListVerdicts (all devices, or the devices of the list).
func (g *GatekeeperClient) Verdicts(ctx context.Context, devices []string) (*apiv1.ListVerdictsResponse, error) {
	var out *apiv1.ListVerdictsResponse
	_, err := g.call(func(c apiv1connect.GatekeeperServiceClient) error {
		r, err := c.ListVerdicts(ctx, connect.NewRequest(&apiv1.ListVerdictsRequest{DeviceIds: devices}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

// Scope is ListScope.
func (g *GatekeeperClient) Scope(ctx context.Context) ([]*apiv1.ScopeDevice, error) {
	var out []*apiv1.ScopeDevice
	_, err := g.call(func(c apiv1connect.GatekeeperServiceClient) error {
		r, err := c.ListScope(ctx, connect.NewRequest(&apiv1.ListScopeRequest{}))
		if err == nil {
			out = r.Msg.GetDevices()
		}
		return err
	})
	return out, err
}

// Presence is ListPresence: when the server nodes last saw each device of the scope (the right presence).
func (g *GatekeeperClient) Presence(ctx context.Context) (*apiv1.ListPresenceResponse, error) {
	var out *apiv1.ListPresenceResponse
	_, err := g.call(func(c apiv1connect.GatekeeperServiceClient) error {
		r, err := c.ListPresence(ctx, connect.NewRequest(&apiv1.ListPresenceRequest{}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

// ChainFile is the chain file of a verifier: base64 of the ManifestChain of GetChain.
func (g *GatekeeperClient) ChainFile(ctx context.Context) ([]byte, error) {
	var chain *signv1.ManifestChain
	_, err := g.call(func(c apiv1connect.GatekeeperServiceClient) error {
		r, err := c.GetChain(ctx, connect.NewRequest(&apiv1.GetChainRequest{}))
		if err == nil {
			chain = r.Msg.GetChain()
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(chain)
	if err != nil {
		return nil, err
	}
	return []byte(base64.StdEncoding.EncodeToString(b) + "\n"), nil
}

// BatchResult is the result of one batch: the results of the node that applied it, and the check on another node.
type BatchResult struct {
	TimeMs      int64
	Node        string // the node that applied the batch
	Results     []*apiv1.VerdictResult
	StateTimeMs int64
	Checked     string   // the other node of the check ("": the token has no other node)
	Differences []string // the entries whose verdict the other node does not have
}

// gatekeeperClockTolerance is the largest time of a batch after the clock of this host (the window of the state machine).
const gatekeeperClockTolerance = 10 * time.Minute

// Send sends the verdicts in batches (at most machine.MaxVerdicts entries and machine.MaxVerdictBatchBytes bytes each), each
// with a new time, and checks each batch on another node. It signs nothing when a server node gives a last time that is
// too far after the clock of this host (lastTime).
func (g *GatekeeperClient) Send(ctx context.Context, verdicts []*signv1.GatekeeperVerdict) ([]*BatchResult, error) {
	parts := splitVerdicts(verdicts)
	last, err := g.lastTime(ctx, len(parts))
	if err != nil {
		return nil, err
	}
	var out []*BatchResult
	for _, part := range parts {
		last = max(g.Now().UnixMilli(), last+1)
		r, err := g.sendBatch(ctx, last, part)
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, nil
}

// lastTimeWait is the longest wait for the last time of the second node.
const lastTimeWait = 10 * time.Second

// lastTime is the time of the last accepted batch for the times of n new batches: the lower time of the first node that
// answers and of a second node of the token (when one answers). A false node can not get a batch with a time far in the
// future (S-666): such a batch is valid later, out of its order, and it refuses each batch before its time. So a time
// that puts a batch more than gatekeeperClockTolerance after the clock of this host is an error.
func (g *GatekeeperClient) lastTime(ctx context.Context, n int) (int64, error) {
	now := g.Now()
	read := func(ctx context.Context, t *apiv1.ProposerTarget) (int64, error) {
		r, err := g.service(t).GetGatekeeper(ctx, connect.NewRequest(&apiv1.GetGatekeeperRequest{}))
		if err != nil {
			return 0, err
		}
		last := r.Msg.GetLastTimeMs()
		if last > now.Add(gatekeeperClockTolerance).UnixMilli()-int64(n) {
			return 0, &futureTimeError{node: t.GetNodeId(), last: last, now: now}
		}
		return last, nil
	}
	var last int64
	var err error
	first := -1
	for i, t := range g.targets {
		if last, err = read(ctx, t); err == nil {
			first = i
			break
		}
		if connect.CodeOf(err) != connect.CodeUnavailable {
			return 0, err
		}
	}
	if first < 0 {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, lastTimeWait)
	defer cancel()
	for _, t := range g.targets[first+1:] {
		second, err := read(ctx, t)
		var future *futureTimeError
		if errors.As(err, &future) {
			return 0, err
		}
		if err == nil {
			return min(last, second), nil
		}
	}
	return last, nil // no second node answered: the time of the first one is in the tolerance
}

// futureTimeError: a server node gives a time of the last batch that is too far after the clock of this host.
type futureTimeError struct {
	node string
	last int64
	now  time.Time
}

func (e *futureTimeError) Error() string {
	return fmt.Sprintf("admin: the server node %s gives %s as the time of the last batch, but the clock of this host is "+
		"%s: no batch is signed (the time of a batch is at most %v after the clock). Compare the clock of this host; if it is "+
		"correct, the server node can be false, or a batch with this time was accepted: tell the admins of the network",
		e.node, time.UnixMilli(e.last).UTC().Format(time.RFC3339), e.now.UTC().Format(time.RFC3339),
		gatekeeperClockTolerance)
}

// splitVerdicts splits the list into batches below the limits (with a margin for the other fields of the body).
func splitVerdicts(list []*signv1.GatekeeperVerdict) [][]*signv1.GatekeeperVerdict {
	var out [][]*signv1.GatekeeperVerdict
	var cur []*signv1.GatekeeperVerdict
	size := 0
	for _, v := range list {
		n := proto.Size(v) + 8
		if len(cur) > 0 && (len(cur) == machine.MaxVerdicts || size+n > machine.MaxVerdictBatchBytes-1024) {
			out = append(out, cur)
			cur, size = nil, 0
		}
		cur = append(cur, v)
		size += n
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// sendBatch signs and sends one batch, then checks it on another node.
func (g *GatekeeperClient) sendBatch(ctx context.Context, t int64, list []*signv1.GatekeeperVerdict) (*BatchResult, error) {
	b := &signv1.GatekeeperVerdictBatch{Version: 1, NetworkId: g.tok.GetNetworkId(), GatekeeperId: g.ID(), TimeMs: t,
		Verdicts: list}
	signed, err := sign.SignMessage(sign.PurposeGatekeeperVerdict, b, g.signer)
	if err != nil {
		return nil, err
	}
	res := &BatchResult{TimeMs: t}
	res.Node, err = g.call(func(c apiv1connect.GatekeeperServiceClient) error {
		r, err := c.SetVerdicts(ctx, connect.NewRequest(&apiv1.SetVerdictsRequest{Batch: signed}))
		if err == nil {
			res.Results, res.StateTimeMs = r.Msg.GetResults(), r.Msg.GetStateTimeMs()
		}
		return err
	})
	if err != nil {
		return nil, timeRefusal(err, t)
	}
	return res, g.check(ctx, res, list)
}

// timeRefusal adds the time of the state of a refused batch to the error (G-16): the operator sees a wrong clock.
func timeRefusal(err error, t int64) error {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return err
	}
	ms, perr := strconv.ParseInt(ce.Meta().Get(machine.StateTimeHeader), 10, 64)
	if perr != nil || ms == 0 {
		return err
	}
	return fmt.Errorf("%w (the time of the batch: %s; the time of the state: %s; compare the clock of this host)", err,
		time.UnixMilli(t).UTC().Format(time.RFC3339Nano), time.UnixMilli(ms).UTC().Format(time.RFC3339Nano))
}

// recordedResults are the results that leave a verdict in the state (the other node must have it).
var recordedResults = []string{machine.VerdictApplied, machine.VerdictUnchanged, machine.VerdictRecorded, machine.VerdictLastOwner,
	machine.VerdictHeld, machine.VerdictOutsideScope, machine.VerdictCarriesTraffic, machine.VerdictSuperseded}

// check reads the verdicts of the batch from another node of the token (G-12) until it has each recorded entry or
// CheckWait ends, and writes the differences into res.
func (g *GatekeeperClient) check(ctx context.Context, res *BatchResult, list []*signv1.GatekeeperVerdict) error {
	want := map[string]*signv1.GatekeeperVerdict{}
	var devices []string
	for i, r := range res.Results {
		if i < len(list) && slices.Contains(recordedResults, r.GetResult()) && r.GetDeviceId() == list[i].GetDeviceId() {
			want[r.GetDeviceId()] = list[i]
			devices = append(devices, r.GetDeviceId())
		}
	}
	var other *apiv1.ProposerTarget
	for _, t := range g.targets {
		if t.GetNodeId() != res.Node {
			other = t
			break
		}
	}
	if other == nil || len(devices) == 0 {
		return nil
	}
	res.Checked = other.GetNodeId()
	deadline := g.Now().Add(g.CheckWait)
	for {
		r, err := g.service(other).ListVerdicts(ctx, connect.NewRequest(&apiv1.ListVerdictsRequest{DeviceIds: devices}))
		if err != nil {
			res.Differences = []string{fmt.Sprintf("the node %s did not answer: %v", other.GetNodeId(), err)}
			return nil
		}
		res.Differences = verdictDifferences(res.TimeMs, want, r.Msg.GetVerdicts())
		if len(res.Differences) == 0 || !g.Now().Before(deadline) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// verdictDifferences are the entries of the batch (time t) that the verdicts of the other node do not have.
func verdictDifferences(t int64, want map[string]*signv1.GatekeeperVerdict, got []*apiv1.VerdictRecord) []string {
	have := map[string]*apiv1.VerdictRecord{}
	for _, v := range got {
		have[v.GetDeviceId()] = v
	}
	var out []string
	for dev, v := range want {
		h := have[dev]
		switch {
		case h == nil || h.GetTimeMs() < t:
			out = append(out, fmt.Sprintf("%s: the other node has no verdict of this batch", dev))
		case h.GetTimeMs() == t && (h.GetState() != v.GetState() || h.GetReason() != v.GetReason()):
			out = append(out, fmt.Sprintf("%s: the other node has the state %s", dev, h.GetState()))
		}
	}
	slices.Sort(out)
	return out
}
