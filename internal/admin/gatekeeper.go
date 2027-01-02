package admin

// The client of a gatekeeper (release 0.60, plan 79 §4.13): signed requests with the key of the token MGK1:… to the
// GatekeeperService. A batch of verdicts has the clock of the client as its time, at least 1 ms after the time of the
// last batch; when a server node gives a last time far after this clock, the client signs nothing (S-666). After a
// batch, the client reads the verdicts from another server node of the token and reports each difference (G-12): a
// false node can answer "applied" and not submit the batch.

import (
	"context"
	"crypto/ed25519"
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
	"github.com/scm2342/magrathea/pkg/deviceproof"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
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
	known   []byte // the chain file of the manifest chain that the start verified
	Now     func() time.Time
	// CheckWait is the longest wait for the verdicts of a batch on the other node (the replication).
	CheckWait time.Duration
	// service is the GatekeeperService of a target (a test replaces it).
	service func(t *apiv1.ProposerTarget) apiv1connect.GatekeeperServiceClient
}

// NewGatekeeperClient is a client of the gatekeeper of the token: it checks the manifest chain from the fingerprint of
// the token first, and then uses only the server nodes of the current manifest.
func NewGatekeeperClient(ctx context.Context, tok *apiv1.GatekeeperToken) (*GatekeeperClient, error) {
	targets, chain, err := verifiedTargets(ctx, tok.GetNetworkId(), tok.GetNetworkFingerprint(), tok.GetTargets())
	if err != nil {
		return nil, err
	}
	known, err := signed.ChainFile(chain.Signed(0))
	if err != nil {
		return nil, err
	}
	g := &GatekeeperClient{tok: tok, signer: sign.NewEd25519Signer(ed25519.NewKeyFromSeed(tok.GetSeed())),
		targets: targets, known: known, Now: time.Now, CheckWait: 30 * time.Second}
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

// ChainFile is the chain file of a verifier: base64 of the ManifestChain of GetChain. The chain leads to the pin and is
// not shorter than the chain of the start of the client.
func (g *GatekeeperClient) ChainFile(ctx context.Context) ([]byte, error) {
	var chain *signv1.ManifestChain
	node, err := g.call(func(c apiv1connect.GatekeeperServiceClient) error {
		r, err := c.GetChain(ctx, connect.NewRequest(&apiv1.GetChainRequest{}))
		if err == nil {
			chain = r.Msg.GetChain()
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	b, err := signed.ChainFile(chain.GetManifests())
	if err != nil {
		return nil, err
	}
	if err := CheckNewerChain(g.Pin(), g.known, b); err != nil {
		return nil, fmt.Errorf("admin: the manifest chain of the server node %s: %w", node, err)
	}
	return append(b, '\n'), nil
}

// CheckNewerChain refuses the chain file next when it does not lead to the pin, or when it is shorter than the known
// chain file or does not continue it (S-676): a shorter chain can have a voter that is not in the network any more.
func CheckNewerChain(pin string, known, next []byte) error {
	v, err := deviceproof.New(deviceproof.Policy{Pin: pin, Chain: known, Audience: "chain"})
	if err != nil {
		return fmt.Errorf("the known chain: %w", err)
	}
	return v.SetChain(next)
}

// BatchResult is the result of one batch: the results of the node that applied it, and the check on another node.
type BatchResult struct {
	TimeMs      int64
	Node        string // the node that applied the batch
	Results     []*apiv1.VerdictResult
	StateTimeMs int64
	Checked     string   // the other node of the check ("": the token has no other node)
	Differences []string // the entries whose result the other node does not confirm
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
	batch, err := sign.SignMessage(sign.PurposeGatekeeperVerdict, b, g.signer)
	if err != nil {
		return nil, err
	}
	res := &BatchResult{TimeMs: t}
	res.Node, err = g.call(func(c apiv1connect.GatekeeperServiceClient) error {
		r, err := c.SetVerdicts(ctx, connect.NewRequest(&apiv1.SetVerdictsRequest{Batch: batch}))
		if err == nil {
			res.Results, res.StateTimeMs = r.Msg.GetResults(), r.Msg.GetStateTimeMs()
		}
		return err
	})
	if err != nil {
		return nil, timeRefusal(err, t)
	}
	if err := checkResults(t, res.Results, list); err != nil {
		return nil, fmt.Errorf("admin: the server node %s gives a false answer to the batch: %w. The batch is perhaps "+
			"not applied: send it again with another server node, and tell the admins of the network", res.Node, err)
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

// checkResults refuses an answer of SetVerdicts that a true server node can not give (S-670): another number or order of
// the devices, an unknown result, or a result of the form that is not the result of the own check of the entry. So each
// entry that goes to the check on another node has a known result.
func checkResults(t int64, results []*apiv1.VerdictResult, list []*signv1.GatekeeperVerdict) error {
	if len(results) != len(list) {
		return fmt.Errorf("%d results for %d entries", len(results), len(list))
	}
	for i, v := range list {
		r := results[i]
		if r.GetDeviceId() != v.GetDeviceId() {
			return fmt.Errorf("the result %d is for the device %q, the entry is for %s", i+1, clip(r.GetDeviceId()),
				v.GetDeviceId())
		}
		form := machine.CheckVerdict(v, t)
		if form != "" && r.GetResult() != form || form == "" && !slices.Contains(entryResults, r.GetResult()) {
			return fmt.Errorf("the device %s has the unknown or wrong result %q", v.GetDeviceId(), clip(r.GetResult()))
		}
	}
	return nil
}

// clip is at most the first 64 bytes of a text of a server node, for an error.
func clip(s string) string { return s[:min(len(s), 64)] }

// entryResults are the results of an entry with a valid form. Each one except unknown-device leaves a verdict in the
// state; ended and dropped can come between the apply and the answer.
var entryResults = []string{machine.VerdictApplied, machine.VerdictUnchanged, machine.VerdictRecorded, machine.VerdictLastOwner,
	machine.VerdictHeld, machine.VerdictOutsideScope, machine.VerdictCarriesTraffic, machine.VerdictSuperseded,
	machine.VerdictEnded, machine.VerdictDropped, machine.VerdictUnknownDevice}

// check compares each result of the batch (checkResults accepted them) with another node of the token (G-12), until the
// other node agrees or CheckWait ends, and writes the differences into res. It asks the other node for each batch: no
// answer of the first node skips the check.
func (g *GatekeeperClient) check(ctx context.Context, res *BatchResult, list []*signv1.GatekeeperVerdict) error {
	i := slices.IndexFunc(g.targets, func(t *apiv1.ProposerTarget) bool { return t.GetNodeId() != res.Node })
	if i < 0 {
		return nil
	}
	other := g.targets[i]
	res.Checked = other.GetNodeId()
	deadline := g.Now().Add(g.CheckWait)
	// The wait between two reads doubles: each server node limits the calls of a gatekeeper in one hour.
	for wait := 500 * time.Millisecond; ; wait = min(2*wait, 4*time.Second) {
		var err error
		if res.Differences, err = g.differences(ctx, g.service(other), res, list); err != nil {
			res.Differences = []string{fmt.Sprintf("the node %s did not answer: %v", other.GetNodeId(), err)}
			return nil
		}
		if len(res.Differences) == 0 || !g.Now().Before(deadline) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// differences are the entries of the batch whose result the other node does not confirm. An entry with a wrong form has
// its result from the own check. For unknown-device, the other node must have no verdict of the device and not have it in
// the scope (the state machine writes a verdict for each device that it knows).
func (g *GatekeeperClient) differences(ctx context.Context, other apiv1connect.GatekeeperServiceClient, res *BatchResult,
	list []*signv1.GatekeeperVerdict) ([]string, error) {
	var devices []string
	unknown := false
	for i, v := range list {
		devices = append(devices, v.GetDeviceId())
		unknown = unknown || res.Results[i].GetResult() == machine.VerdictUnknownDevice
	}
	r, err := other.ListVerdicts(ctx, connect.NewRequest(&apiv1.ListVerdictsRequest{DeviceIds: devices}))
	if err != nil {
		return nil, err
	}
	have := map[string]*apiv1.VerdictRecord{}
	for _, v := range r.Msg.GetVerdicts() {
		have[v.GetDeviceId()] = v
	}
	scope := map[string]bool{}
	if unknown {
		r, err := other.ListScope(ctx, connect.NewRequest(&apiv1.ListScopeRequest{}))
		if err != nil {
			return nil, err
		}
		for _, d := range r.Msg.GetDevices() {
			scope[d.GetDeviceId()] = true
		}
	}
	var out []string
	for i, v := range list {
		dev, result, h := v.GetDeviceId(), res.Results[i].GetResult(), have[v.GetDeviceId()]
		switch {
		case machine.CheckVerdict(v, res.TimeMs) != "":
		case result == machine.VerdictUnknownDevice:
			if h != nil || scope[dev] {
				out = append(out, fmt.Sprintf("%s: the other node knows the device (the first result: %s)", dev, result))
			}
		case h == nil || h.GetTimeMs() < res.TimeMs:
			out = append(out, fmt.Sprintf("%s: the other node has no verdict of this batch", dev))
		case h.GetTimeMs() > res.TimeMs: // a later batch of this gatekeeper replaced the verdict
		case h.GetState() != v.GetState() || h.GetReason() != v.GetReason():
			out = append(out, fmt.Sprintf("%s: the other node has the state %s", dev, h.GetState()))
		case h.GetResult() != result:
			out = append(out, fmt.Sprintf("%s: the other node has the result %s (the first result: %s)", dev, h.GetResult(),
				result))
		}
	}
	slices.Sort(out)
	return out, nil
}
