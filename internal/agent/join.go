package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/oidcflow"
	"github.com/scm2342/magrathea/internal/sign"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"
)

// Confirmation is what the user confirms before the enrollment (plans/13: organization or network fingerprint).
type Confirmation struct {
	NetworkName string
	Fingerprint []byte
	RootKey     []byte // the offline root that confirmed the node; nil without a root
	Endpoints   []string
	Idp         string // release 0.21: the enrollment with this IdP (the user logs in there); empty: a token
	Request     bool   // release 0.22: an access request (an approver decides)
}

// OidcJoin is an enrollment with an IdP instead of a token (release 0.21, plan 32 §5.3).
type OidcJoin struct {
	Idp  string // empty: the IdP of the descriptor
	Flow oidcflow.Options
	// Request: an access request instead of the IdP (release 0.22, plan 32 §5.2).
	Request *AccessJoin
}

// AccessJoin is an access request without a credential: an approver decides (plan 32 §5.2).
type AccessJoin struct {
	ClaimedName, ClaimedEmail string // not verified: the approver checks them through another channel
	// Show shows the verification code and the ID of the request: the user tells the approver the code.
	Show func(code, requestID string, expires time.Time)
	// Interval is the time between the polls (default 10 s).
	Interval time.Duration
	// Documents shows the required documents of the network (release 0.40, plan 47 §5.4) and reports whether the
	// requester accepts them; nil: the request accepts none (the user accepts them after the approval).
	Documents func(docs []*apiv1.Document) bool
}

// ErrAccessDenied: an approver denied the access request.
var ErrAccessDenied = errors.New("agent: the access request was denied")

// ErrNotConfirmed means that the user did not confirm the network.
var ErrNotConfirmed = errors.New("agent: the enrollment was not confirmed")

// Join verifies the descriptor in text, asks confirm, makes the keys and enrolls the device as name.
func (a *Agent) Join(ctx context.Context, text, name, platform string, confirm func(Confirmation) bool) (*apiv1.EnrollResponse, error) {
	return a.JoinWith(ctx, text, name, platform, confirm, nil)
}

// JoinWith is Join; with oj, a descriptor without a token enrolls with the IdP (the user logs in there).
func (a *Agent) JoinWith(ctx context.Context, text, name, platform string, confirm func(Confirmation) bool, oj *OidcJoin) (*apiv1.EnrollResponse, error) {
	if _, err := os.Stat(a.path("agent.json")); err == nil {
		return nil, errors.New("agent: this device is already enrolled")
	}
	sd, err := joindesc.Parse(text)
	if err != nil {
		return nil, err
	}
	d, err := joindesc.Peek(sd)
	if err != nil {
		return nil, err
	}
	// Plan 73 §14: the join text of a workload class is for the library libmagrathea-embed, not for a device.
	if c := d.GetWorkloadClass(); c != "" || strings.HasPrefix(sd.GetToken(), joindesc.WorkloadTokenPrefix) {
		if c != "" {
			c = " " + c
		}
		return nil, fmt.Errorf("agent: this join text is for the instances of the workload class%s (an application "+
			"with the library libmagrathea-embed), not for a device: ask your admin for an invitation", c)
	}
	chain, err := fetchChain(ctx, d)
	if err != nil {
		return nil, err
	}
	v, err := joindesc.Verify(sd, chain, a.opt.Now())
	if err != nil {
		return nil, err
	}
	// A descriptor with a token: the token; without a token: the access request, or the IdP (of oj, else of the
	// descriptor).
	idp := ""
	switch {
	case v.Token != "" && oj != nil && oj.Idp != "":
		return nil, errors.New("agent: the descriptor has a token: join without an IdP")
	case v.Token != "" && oj != nil && oj.Request != nil:
		return nil, errors.New("agent: the descriptor has a token: join without a request")
	case v.Token != "":
	case oj != nil && oj.Request != nil:
		if oj.Idp != "" {
			return nil, errors.New("agent: an access request has no IdP")
		}
	case oj == nil:
		return nil, errors.New("agent: the descriptor has no token: it is for the enrollment with an IdP or an access request")
	default:
		if idp = oj.Idp; idp == "" {
			idp = d.GetOidcDisplay()
		}
		if idp == "" {
			return nil, errors.New("agent: the descriptor names no IdP: give the IdP")
		}
	}
	if !confirm(Confirmation{NetworkName: d.GetNetworkName(), Fingerprint: d.GetNetworkFingerprint(), RootKey: v.RootKey,
		Endpoints: d.GetEndpoints(), Idp: idp, Request: v.Token == "" && oj.Request != nil}) {
		return nil, ErrNotConfirmed
	}

	// Keys: the private keys never leave the device (plans/03).
	for _, dir := range []string{"keys", "trust/manifests"} {
		if err := os.MkdirAll(a.path(dir), 0o750); err != nil {
			return nil, err
		}
	}
	nebPub, signer, err := a.keys.Make(SlotCurrent)
	if err != nil {
		return nil, err
	}
	pub := signer.Public().Key
	a.sign = signer

	if v.Token == "" && oj.Request != nil {
		r, err := a.requestAccess(ctx, text, d, name, platform, nebPub, pub, oj.Request)
		if err != nil {
			return nil, err
		}
		return a.joined(r, d, chain, name)
	}
	if idp != "" {
		r, err := a.enrollOidc(ctx, d, name, platform, idp, nebPub, pub, oj.Flow)
		if err != nil {
			return nil, err
		}
		return a.joined(r, d, chain, name)
	}
	// The token: its value only for the proof (F21); the node gets the hash and the proof, not the value.
	th := sha256.Sum256([]byte(v.Token))
	proofKey := joindesc.TokenProofKey(v.Token)
	var resp *connect.Response[apiv1.EnrollResponse]
	// A node that just started has no quorum yet, and the first packets in a new network can fail: try again for a
	// short time, but only when the node did not take the request (no connection, or the refusal "no quorum" before
	// the proposal). A timeout after the request can mean that the enrollment happened: no retry then.
	deadline := a.opt.Now().Add(joinRetry)
	for pause := time.Second; ; pause = min(2*pause, 5*time.Second) {
		body, err := sign.SignMessage(sign.PurposeEnroll, &apiv1.EnrollBody{Version: 1, NetworkFingerprint: d.GetNetworkFingerprint(),
			TokenHash: th[:], DeviceName: name, Platform: platform, NebulaPubkey: nebPub, SigningPubkey: pub,
			TimeMs: a.opt.Now().UnixMilli()}, a.sign)
		if err != nil {
			return nil, err
		}
		proof, err := sign.Sign(sign.PurposeEnrollToken, body.GetBody(), proofKey)
		if err != nil {
			return nil, err
		}
		for _, ep := range d.GetEndpoints() {
			c := apiv1connect.NewEnrollServiceClient(apiclient.New(d.GetPins(), nil, ""), ep)
			resp, err = c.Enroll(ctx, connect.NewRequest(&apiv1.EnrollRequest{TokenHash: th[:], TokenProof: proof.GetSignatures(),
				Features: devfeature.Report(),
				Body:     body}))
			if err == nil || connect.CodeOf(err) != connect.CodeUnavailable {
				break
			}
		}
		if err == nil {
			break
		}
		if !retryEnroll(err) || a.opt.Now().Add(pause).After(deadline) {
			return nil, fmt.Errorf("agent: enrollment: %w", err)
		}
		a.opt.Log.Info("enrollment: the node is not ready, try again", "error", err, "pause", pause)
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("agent: enrollment: %w", err)
		case <-time.After(pause):
		}
	}
	return a.joined(resp.Msg, d, chain, name)
}

// fetchChain gets the manifest chain from an endpoint of the descriptor (TLS with its pins). Version 1 must match the
// fingerprint; then the caller verifies the descriptor against the chain (plans/16).
func fetchChain(ctx context.Context, d *signv1.Descriptor) (*manifest.Chain, error) {
	var lastErr error
	for _, ep := range d.GetEndpoints() {
		c := apiv1connect.NewEnrollServiceClient(apiclient.New(d.GetPins(), nil, ""), ep)
		resp, err := c.GetNetworkManifests(ctx, connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
		if err != nil {
			lastErr = err
			continue
		}
		ms := resp.Msg.GetManifests()
		if len(ms) == 0 {
			lastErr = errors.New("no manifest")
			continue
		}
		chain, err := manifest.New(ms[0], d.GetNetworkFingerprint())
		if err != nil {
			return nil, err
		}
		for _, m := range ms[1:] {
			if err := chain.Append(m); err != nil {
				return nil, err
			}
		}
		return chain, nil
	}
	return nil, fmt.Errorf("agent: no endpoint of the descriptor answered: %v", lastErr)
}

// joined stores the state of the enrolled device: the chain, the generation with the certificates, agent.json.
func (a *Agent) joined(r *apiv1.EnrollResponse, d *signv1.Descriptor, chain *manifest.Chain, name string) (*apiv1.EnrollResponse, error) {
	a.chain = chain
	a.state = &State{DeviceID: r.GetDeviceId(), DeviceName: name, NetworkName: d.GetNetworkName(),
		Fingerprint: hex.EncodeToString(d.GetNetworkFingerprint()), NodeID: d.GetIssuerNodeId(), Endpoints: d.GetEndpoints(),
		Pins: d.GetPins(), DeviceState: storedState(r.GetState()), APIPort: apiPort(d.GetEndpoints()),
		KeysCreatedMs: a.opt.Now().UnixMilli(), VerificationCode: r.GetVerificationCode()}
	// ADR-0070 (P-02): the user of the socket who joined the host may switch and forget it.
	if o := a.onboardOwner.Load(); o != nil && *o != superUserID && *o != a.own.id {
		a.state.JoinedBy = *o
	}
	for _, s := range chain.Signed(0) {
		b, err := proto.Marshal(s)
		if err != nil {
			return nil, err
		}
		pm := manifestVersion(s)
		if err := generation.WriteFileAtomic(a.path("trust", "manifests", fmt.Sprintf("%d.pb", pm)), b, 0o640); err != nil {
			return nil, err
		}
		a.state.ManifestVersion = pm
	}
	if err := a.addManifests(r.GetManifests()); err != nil {
		return nil, err
	}
	if _, err := a.writeGeneration(r.GetConfig(), certs{bootstrap: r.GetCerts().GetBootstrapCert(),
		operational: r.GetCerts().GetOperationalCert()}); err != nil {
		return nil, err
	}
	// A new join ends a "forget" (plan 41 §2.2, P-07): the marker of the declarative join goes.
	if err := os.Remove(a.path(forgottenFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The state comes last: the path unit of the agent starts the agent when agent.json exists (plans/18).
	if err := a.saveState(); err != nil {
		return nil, err
	}
	return r, nil
}

func manifestVersion(s *signv1.Signed) uint64 {
	m := &signv1.Manifest{}
	_ = proto.Unmarshal(s.GetBody(), m)
	return m.GetVersion()
}

// storedState is the state of the device in the state file of the agent ("unknown" for a state that the agent does
// not keep). The texts for persons use internal/labels.
func storedState(s apiv1.DeviceState) string {
	switch s {
	case apiv1.DeviceState_DEVICE_STATE_ACTIVE:
		return "active"
	case apiv1.DeviceState_DEVICE_STATE_PENDING:
		return "pending"
	case apiv1.DeviceState_DEVICE_STATE_QUARANTINED:
		return "quarantined"
	case apiv1.DeviceState_DEVICE_STATE_SUSPENDED:
		return "suspended"
	case apiv1.DeviceState_DEVICE_STATE_REVOKED:
		return "revoked"
	case apiv1.DeviceState_DEVICE_STATE_LAPSED:
		return "lapsed"
	}
	return "unknown"
}

// apiPort is the port of the first endpoint: the API has the same port on the overlay address of the node.
func apiPort(endpoints []string) int {
	for _, ep := range endpoints {
		if u, err := urlHostPort(ep); err == nil {
			if _, p, err := net.SplitHostPort(u); err == nil {
				if n, err := strconv.Atoi(p); err == nil {
					return n
				}
			}
		}
	}
	return 4242
}

func urlHostPort(ep string) (string, error) {
	const prefix = "https://"
	if len(ep) <= len(prefix) || ep[:len(prefix)] != prefix {
		return "", errors.New("not an https endpoint")
	}
	return ep[len(prefix):], nil
}

// client calls the API of the server nodes (targets): first through the overlay, then through the underlay
// endpoints (HTTPS fallback, plans/02); the node of the last success first (plans/23).
type client struct {
	a       *Agent
	osUser  string      // for a local frontend (plans/13); empty for the agent
	session string      // session header value, or empty
	signer  sign.Signer // nil: the current key of the agent
	mu      sync.Mutex
	https   map[string]*http.Client
}

func (a *Agent) newClient() *client { return &client{a: a, https: map[string]*http.Client{}} }

// reset drops the HTTP clients (after a key rotation: they sign with the old key).
func (c *client) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.https = map[string]*http.Client{}
}

// target is one address of the API of a server node: the TLS pins and the node ID (the signed requests name the
// node, plans/16) belong to that node.
type target struct {
	base    string // https://host:port
	node    string
	pins    [][]byte
	overlay bool
}

// targets returns the addresses of the API of all server nodes of the current manifest (plans/23): the overlay
// address of each node (from the configuration), then the API endpoints of each node, then the endpoints of the
// join descriptor (its node). The node of the last success comes first.
func (a *Agent) targets() []target {
	a.mu.RLock()
	var nodes []*signv1.ManifestNode
	if a.chain != nil {
		nodes = a.chain.Current().GetNodes()
	}
	a.mu.RUnlock()
	overlay := map[string]string{}
	if b := a.currentBundle(); b != nil {
		for _, n := range b.GetServerNodes() {
			overlay[n.GetNodeId()] = n.GetIp4()
		}
		if len(b.GetServerNodes()) == 0 { // a server before 0.6: the lighthouses are the node of the join descriptor
			var cfg struct {
				Lighthouse struct {
					Hosts []string `yaml:"hosts"`
				} `yaml:"lighthouse"`
			}
			if yaml.Unmarshal(b.GetNebulaConfig(), &cfg) == nil && len(cfg.Lighthouse.Hosts) > 0 {
				overlay[a.state.NodeID] = cfg.Lighthouse.Hosts[0]
			}
		}
	}
	var out []target
	seen := map[string]bool{}
	add := func(t target) {
		if k := t.base + "\x00" + t.node; !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	port := func(n *signv1.ManifestNode) string {
		for _, e := range n.GetApiEndpoints() {
			if u, err := url.Parse(e); err == nil && u.Port() != "" {
				return u.Port()
			}
		}
		return strconv.Itoa(a.state.APIPort)
	}
	for _, n := range nodes {
		if ip, ok := overlay[n.GetId()]; ok && !a.opt.UnderlayOnly {
			add(target{base: "https://" + net.JoinHostPort(ip, port(n)), node: n.GetId(), pins: [][]byte{n.GetTlsSpkiHash()},
				overlay: true})
		}
	}
	for _, n := range nodes {
		for _, e := range n.GetApiEndpoints() {
			add(target{base: e, node: n.GetId(), pins: [][]byte{n.GetTlsSpkiHash()}})
		}
	}
	// The endpoints of the join descriptor (F06 of plan 30): only for a node of the current manifest, and only the
	// ones that the manifest lists for it when it lists any.
	for _, e := range a.state.Endpoints {
		if descriptorEndpoint(nodes, a.state.NodeID, e) {
			add(target{base: e, node: a.state.NodeID, pins: a.state.Pins})
		}
	}
	// ADR-0063: the old voters of the last 10 minutes last.
	slices.SortStableFunc(out, func(x, y target) int {
		ox, oy := a.recentOldVoter(x.node), a.recentOldVoter(y.node)
		switch {
		case ox && !oy:
			return 1
		case oy && !ox:
			return -1
		}
		return 0
	})
	if last, _ := a.lastNode.Load().(string); last != "" && !a.recentOldVoter(last) {
		slices.SortStableFunc(out, func(x, y target) int {
			switch {
			case x.node == last && y.node != last:
				return -1
			case y.node == last && x.node != last:
				return 1
			}
			return 0
		})
	}
	// The owner, 2026-12-10: when the overlay can not work, its addresses come last (each one cost the connect timeout
	// of 5 s); the address that answered last comes first for a minute.
	if !a.overlayUsable() {
		slices.SortStableFunc(out, func(x, y target) int {
			switch {
			case x.overlay && !y.overlay:
				return 1
			case y.overlay && !x.overlay:
				return -1
			}
			return 0
		})
	}
	// S-255 (SR-2026-12-10): not the address of a recent old voter (ADR-0063: the old voters last).
	if base := a.recentBase(); base != "" && !slices.ContainsFunc(out, func(t target) bool {
		return t.base == base && a.recentOldVoter(t.node)
	}) {
		slices.SortStableFunc(out, func(x, y target) int {
			switch {
			case x.base == base && y.base != base:
				return -1
			case y.base == base && x.base != base:
				return 1
			}
			return 0
		})
	}
	if a.testTargets != nil {
		out = a.testTargets(out)
	}
	return out
}

// lastBaseFor is how long the address that answered last comes first; then the order of targets applies again (the
// overlay, when it works again).
const lastBaseFor = time.Minute

type answeredBase struct {
	base string
	at   time.Time
}

// now is opt.Now, or the clock (an agent of a test without options).
func (a *Agent) now() time.Time {
	if a.opt.Now == nil {
		return time.Now()
	}
	return a.opt.Now()
}

// answered records the address of a successful call.
func (a *Agent) answered(base string) { a.lastBase.Store(answeredBase{base, a.now()}) }

// recentBase is the address that answered in the last minute ("": none).
func (a *Agent) recentBase() string {
	b, _ := a.lastBase.Load().(answeredBase)
	if b.base == "" || a.now().Sub(b.at) > lastBaseFor {
		return ""
	}
	return b.base
}

// overlayUsable reports whether the overlay can carry a call now: the device is not disconnected, and Nebula answers
// on its control socket. Without a Nebula (tests), it is usable.
func (a *Agent) overlayUsable() bool {
	if a.opt.Dir != "" {
		if _, off := a.disconnected(); off {
			return false
		}
	}
	if a.nebula == nil {
		return true
	}
	_, err := a.nebula.Hostmap()
	return err == nil
}

// oldVoter reports whether the node is a non-voter or not a node in the newest manifest of this agent (ADR-0063).
func (a *Agent) oldVoter(node string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.chain == nil {
		return false
	}
	for _, n := range a.chain.Current().GetNodes() {
		if n.GetId() == node {
			return n.GetRole() != signv1.ManifestNode_ROLE_VOTER
		}
	}
	return true
}

// recentOldVoter reports whether the node served an older manifest as an old voter in the last 10 minutes.
func (a *Agent) recentOldVoter(node string) bool {
	v, ok := a.oldVoters.Load(node)
	return ok && a.opt.Now().Sub(v.(time.Time)) < 10*time.Minute
}

// descriptorEndpoint reports whether the endpoint e of the join descriptor of node id is still valid under the
// nodes of the current manifest (without a manifest: yes, before the join completes).
func descriptorEndpoint(nodes []*signv1.ManifestNode, id, e string) bool {
	if len(nodes) == 0 {
		return true
	}
	for _, n := range nodes {
		if n.GetId() == id {
			return len(n.GetApiEndpoints()) == 0 || slices.Contains(n.GetApiEndpoints(), e)
		}
	}
	return false
}

type nodeKey struct{}

// WithNode limits the API calls of ctx to the server node id (`magrathea monitor`: each node on its own).
func WithNode(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, nodeKey{}, id)
}

// NodeFrom returns the node of WithNode, or "".
func NodeFrom(ctx context.Context) string { id, _ := ctx.Value(nodeKey{}).(string); return id }

// closeIdle closes the idle connections of the clients of c.
func (c *client) closeIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range c.https {
		h.CloseIdleConnections()
	}
}

func (c *client) http(t target) *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := t.base + "\x00" + t.node
	for _, p := range t.pins { // a new pin (a new key of the node): a new client
		k += "\x00" + string(p)
	}
	h := c.https[k]
	if h == nil {
		s := c.signer
		if s == nil {
			s = c.a.signer()
		}
		h = apiclient.NewWithClock(t.pins, s, t.node, c.osUser, c.session, &c.a.clock)
		c.https[k] = h
	}
	return h
}

// callTimeout is the deadline of one call of the agent when the caller has none (the long-poll has its own): a
// request on a connection that died without a close must not wait forever (08 G4).
var callTimeout = 30 * time.Second

// agentCall runs fn with the AgentService of each base until one answers. The next base is tried when the
// connection failed (also a connect timeout), but not when the caller's context ended or the node answered. When each
// base failed, the error names each base with its error (addrErrors).
func (c *client) agentCall(ctx context.Context, fn func(context.Context, apiv1connect.AgentServiceClient) error) error {
	err := c.agentCallOnce(ctx, fn)
	// No node answered with its pin: maybe the nodes have new keys (a restore from a backup, ADR-0046).
	if retryable(ctx, err) && c.a.rediscover(ctx) {
		err = c.agentCallOnce(ctx, fn)
	}
	return err
}

func (c *client) agentCallOnce(ctx context.Context, fn func(context.Context, apiv1connect.AgentServiceClient) error) error {
	err := errors.New("no address of a server node")
	var tries addrErrors
	targets := c.a.targets()
	if n, ok := ctx.Value(startNodeKey{}).(int); ok {
		targets = startAtNode(targets, n)
	}
	for _, t := range targets {
		cctx, cancel := ctx, context.CancelFunc(func() {})
		if _, ok := ctx.Deadline(); !ok {
			cctx, cancel = context.WithTimeout(ctx, callTimeout)
		}
		err = fn(cctx, apiv1connect.NewAgentServiceClient(c.http(t), t.base))
		cancel()
		if !retryable(ctx, err) {
			if err == nil {
				c.a.lastNode.Store(t.node)
				c.a.answered(t.base)
			}
			return err
		}
		tries = append(tries, addrError{t.base, err})
	}
	return tries.result(err)
}

// startNodeKey is the number of the server node where a call starts (startAtNode).
type startNodeKey struct{}

// startAtNode returns the targets with those of the node number n (modulo the nodes, in their order) first.
func startAtNode(ts []target, n int) []target {
	var nodes []string
	for _, t := range ts {
		if !slices.Contains(nodes, t.node) {
			nodes = append(nodes, t.node)
		}
	}
	if len(nodes) < 2 {
		return ts
	}
	first := nodes[n%len(nodes)]
	out := make([]target, 0, len(ts))
	for _, t := range ts {
		if t.node == first {
			out = append(out, t)
		}
	}
	for _, t := range ts {
		if t.node != first {
			out = append(out, t)
		}
	}
	return out
}

// agentCallOn is agentCall with only the addresses of the node id.
func (c *client) agentCallOn(ctx context.Context, id string, fn func(context.Context, apiv1connect.AgentServiceClient) error) error {
	err := errors.New("no address of the node")
	var tries addrErrors
	for _, t := range c.a.targets() {
		if t.node != id {
			continue
		}
		err = fn(ctx, apiv1connect.NewAgentServiceClient(c.http(t), t.base))
		if !retryable(ctx, err) {
			return err
		}
		tries = append(tries, addrError{t.base, err})
	}
	return tries.result(err)
}

// Retryable reports whether a call should try the next address of the node: the connection failed, and the
// caller's context is still valid.
func Retryable(ctx context.Context, err error) bool { return retryable(ctx, err) }

func retryable(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	switch connect.CodeOf(err) {
	case connect.CodeUnavailable, connect.CodeUnknown, connect.CodeDeadlineExceeded:
		return true
	}
	return false
}

// Call runs fn with an HTTP client (pinned TLS, signed requests of this device) for each address of the node,
// until one answers (the same order and fallback as the agent).
func (a *Agent) Call(ctx context.Context, fn func(h *http.Client, base string) error) error {
	return a.CallAs(ctx, "", "", fn)
}

// CallAs is Call for a local frontend: the operating-system user and the session go into each request.
func (a *Agent) CallAs(ctx context.Context, osUser, session string, fn func(h *http.Client, base string) error) error {
	c := a.newClient()
	c.osUser, c.session = osUser, session
	defer c.closeIdle() // a client for each call: no idle connection stays on the node (S-04)
	var err error
	var tries addrErrors
	only := NodeFrom(ctx)
	for _, t := range a.targets() {
		if only != "" && t.node != only {
			continue
		}
		err = fn(c.http(t), t.base)
		if !retryable(ctx, err) {
			if err == nil {
				a.lastNode.Store(t.node)
				a.answered(t.base)
			}
			return err
		}
		tries = append(tries, addrError{t.base, err})
	}
	return tries.result(err)
}

// Identity is the identity of the enrolled device: its signing key, its device ID and the network ID of the
// verified manifest chain.
func (a *Agent) Identity() (signer sign.Signer, deviceID, networkID string) {
	return a.signer(), a.state.DeviceID, a.chain.Current().GetNetworkId()
}

// joinRetry is the time in which Join tries again (retryEnroll).
var joinRetry = 60 * time.Second

// retryEnroll: the node did not take the request: no connection, or the refusal for a missing quorum.
func retryEnroll(err error) bool {
	if connect.CodeOf(err) != connect.CodeUnavailable {
		return false
	}
	m := err.Error()
	return strings.Contains(m, "has no quorum") || strings.Contains(m, "dial tcp")
}

// enrollOidc enrolls with the IdP (plan 32 §5.3): the signed body names the IdP; the user logs in at the IdP; the node
// that began the flow completes it (any credential node accepts the challenge).
func (a *Agent) enrollOidc(ctx context.Context, d *signv1.Descriptor, name, platform, idp string, nebPub, pub []byte,
	flow oidcflow.Options) (*apiv1.EnrollResponse, error) {
	body, err := sign.SignMessage(sign.PurposeEnroll, &apiv1.EnrollBody{Version: 1, NetworkFingerprint: d.GetNetworkFingerprint(),
		DeviceName: name, Platform: platform, NebulaPubkey: nebPub, SigningPubkey: pub, TimeMs: a.opt.Now().UnixMilli(),
		Idp: idp}, a.sign)
	if err != nil {
		return nil, err
	}
	var c apiv1connect.EnrollServiceClient
	var out *apiv1.EnrollResponse
	begin := func(ctx context.Context, flow string, port uint32) (*apiv1.BeginOidcLoginResponse, error) {
		req := &apiv1.BeginOidcEnrollRequest{Body: body, Flow: flow, Port: port, Features: devfeature.Report()}
		var lastErr error
		for _, ep := range d.GetEndpoints() {
			cl := apiv1connect.NewEnrollServiceClient(apiclient.New(d.GetPins(), nil, ""), ep)
			resp, err := cl.BeginOidcEnroll(ctx, connect.NewRequest(req))
			if err == nil {
				c = cl
				return resp.Msg.GetBegin(), nil
			}
			if lastErr = err; connect.CodeOf(err) != connect.CodeUnavailable {
				break
			}
		}
		return nil, fmt.Errorf("agent: enrollment with the IdP %s: %w", idp, lastErr)
	}
	complete := func(ctx context.Context, b *apiv1.BeginOidcLoginResponse, state, code, errText string) (bool, error) {
		resp, err := c.CompleteOidcEnroll(ctx, connect.NewRequest(&apiv1.CompleteOidcEnrollRequest{Challenge: b.GetChallenge(),
			Body: body, State: state, Code: code, Error: errText, Features: devfeature.Report()}))
		if err != nil {
			return false, err
		}
		if resp.Msg.GetPending() {
			return true, nil
		}
		out = resp.Msg.GetEnrollment()
		return false, nil
	}
	if err := oidcflow.Run(ctx, flow, begin, complete); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errors.New("agent: the enrollment with the IdP gave no answer")
	}
	return out, nil
}

// requestAccess sends an access request (plan 32 §5.2) and polls it until an approver decided.
func (a *Agent) requestAccess(ctx context.Context, text string, d *signv1.Descriptor, name, platform string, nebPub,
	pub []byte, o *AccessJoin) (*apiv1.EnrollResponse, error) {
	eb := &apiv1.EnrollBody{Version: 1, NetworkFingerprint: d.GetNetworkFingerprint(), DeviceName: name, Platform: platform,
		NebulaPubkey: nebPub, SigningPubkey: pub, TimeMs: a.opt.Now().UnixMilli()}
	if o.Documents != nil {
		docs, err := a.joinDocuments(ctx, d)
		if err != nil {
			return nil, err
		}
		if len(docs) > 0 && o.Documents(docs) {
			for _, doc := range docs {
				eb.AcceptedDocuments = append(eb.AcceptedDocuments, doc.GetHash())
			}
		}
	}
	body, err := sign.SignMessage(sign.PurposeEnroll, eb, a.sign)
	if err != nil {
		return nil, err
	}
	var resp *connect.Response[apiv1.RequestAccessResponse]
	var lastErr error
	for _, ep := range d.GetEndpoints() {
		c := apiv1connect.NewEnrollServiceClient(apiclient.New(d.GetPins(), nil, ""), ep)
		resp, lastErr = c.RequestAccess(ctx, connect.NewRequest(&apiv1.RequestAccessRequest{Body: body,
			ClaimedName: o.ClaimedName, ClaimedEmail: o.ClaimedEmail, Features: devfeature.Report()}))
		if lastErr == nil || connect.CodeOf(lastErr) != connect.CodeUnavailable {
			break
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("agent: access request: %w", lastErr)
	}
	id := resp.Msg.GetRequestId()
	// Plan 40 §3.4 (question 276): the request continues after a stop of the process (the Android app): its file.
	pending := PendingAccess{RequestID: id, Descriptor: text, Name: name, Code: resp.Msg.GetVerificationCode(),
		ExpiresMs: resp.Msg.GetExpiresMs()}
	if err := a.savePendingAccess(pending); err != nil {
		return nil, err
	}
	if o.Show != nil {
		o.Show(resp.Msg.GetVerificationCode(), id, time.UnixMilli(resp.Msg.GetExpiresMs()))
	}
	r, err := a.pollAccess(ctx, d, id, o.Interval)
	if err == nil || !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		_ = os.Remove(a.path(pendingAccessFile)) // decided (or refused): the file goes; a stop keeps it
	}
	return r, err
}

// joinDocuments gets the required documents of the network for a new user from a node of the descriptor (pinned TLS;
// release 0.40, plan 47 §5.4). The texts must pass the check of the state machine (no control characters). A node of
// an earlier release has no call: no documents.
func (a *Agent) joinDocuments(ctx context.Context, d *signv1.Descriptor) ([]*apiv1.Document, error) {
	var lastErr error
	for _, ep := range d.GetEndpoints() {
		c := apiv1connect.NewEnrollServiceClient(apiclient.New(d.GetPins(), nil, ""), ep)
		resp, err := c.ListJoinDocuments(ctx, connect.NewRequest(&apiv1.ListJoinDocumentsRequest{}))
		switch connect.CodeOf(err) {
		case connect.CodeUnimplemented, connect.CodeNotFound:
			return nil, nil
		}
		if err != nil {
			lastErr = err
			continue
		}
		for _, doc := range resp.Msg.GetDocuments() {
			if consent.CheckText("the title", doc.GetTitle(), consent.MaxTitle, false) != nil ||
				consent.CheckText("the text", doc.GetText(), consent.MaxText, true) != nil || len(doc.GetHash()) != 32 {
				return nil, fmt.Errorf("agent: the node gave a document %s that is not plain text", doc.GetId())
			}
		}
		if len(resp.Msg.GetDocuments()) == 0 {
			return nil, nil
		}
		// S-204 (SR-2026-12-09): the hashes that the request signs are the hashes of the texts that it shows: the
		// network ID from the manifests of the fingerprint.
		chain, err := fetchChain(ctx, d)
		if err != nil {
			return nil, err
		}
		if err := checkJoinDocuments(chain.Current().GetNetworkId(), resp.Msg.GetDocuments()); err != nil {
			return nil, err
		}
		return resp.Msg.GetDocuments(), nil
	}
	return nil, fmt.Errorf("agent: the documents of the network: %w", lastErr)
}

// checkJoinDocuments checks that each document matches its hash for the network (S-204).
func checkJoinDocuments(networkID string, docs []*apiv1.Document) error {
	for _, doc := range docs {
		if !bytes.Equal(consent.DocumentHash(networkID, doc), doc.GetHash()) {
			return fmt.Errorf("agent: the node gave a document %s that does not match its hash", doc.GetId())
		}
	}
	return nil
}

// pollAccess asks the node until an approver decided the access request id.
func (a *Agent) pollAccess(ctx context.Context, d *signv1.Descriptor, id string, interval time.Duration) (*apiv1.EnrollResponse, error) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		poll, err := sign.SignMessage(sign.PurposeAccessPoll, &apiv1.AccessPoll{RequestId: id, TimeMs: a.opt.Now().UnixMilli()}, a.sign)
		if err != nil {
			return nil, err
		}
		var r *connect.Response[apiv1.GetAccessRequestResponse]
		for _, ep := range d.GetEndpoints() {
			c := apiv1connect.NewEnrollServiceClient(apiclient.New(d.GetPins(), nil, ""), ep)
			if r, err = c.GetAccessRequest(ctx, connect.NewRequest(&apiv1.GetAccessRequestRequest{Poll: poll})); err == nil {
				break
			}
		}
		switch {
		case err != nil && (connect.CodeOf(err) == connect.CodeNotFound || connect.CodeOf(err) == connect.CodeFailedPrecondition ||
			connect.CodeOf(err) == connect.CodeUnauthenticated):
			return nil, fmt.Errorf("agent: access request %s: %w", id, err)
		case err != nil:
			a.opt.Log.Info("access request: poll failed, try again", "error", err) // a lost node or a lost quorum
		case r.Msg.GetState() == "denied":
			return nil, ErrAccessDenied
		case r.Msg.GetState() == "approved":
			return r.Msg.GetEnrollment(), nil
		}
	}
}

// pendingAccessFile is the access request that waits for an approver (plan 40 §3.4).
const pendingAccessFile = "access-request.json"

// PendingAccess is an access request that waits for an approver: the app continues it after a stop (question 276).
type PendingAccess struct {
	RequestID  string `json:"request_id"`
	Descriptor string `json:"descriptor"` // the MGJ1 text or join link (no token: not a secret)
	Name       string `json:"name"`
	Code       string `json:"code"`
	ExpiresMs  int64  `json:"expires_ms"`
	// Owner is the user of the agent socket who made the request (S-52; empty: no socket, for example Android).
	Owner string `json:"owner,omitempty"`
}

func (a *Agent) savePendingAccess(p PendingAccess) error {
	if o := a.onboardOwner.Load(); o != nil {
		p.Owner = *o
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(a.path(pendingAccessFile), b, 0o600)
}

// Pending returns the access request that waits (ok false: none, or it ended).
func (a *Agent) Pending() (PendingAccess, bool) {
	var p PendingAccess
	b, err := os.ReadFile(a.path(pendingAccessFile))
	if err != nil || json.Unmarshal(b, &p) != nil || p.RequestID == "" {
		return p, false
	}
	if p.ExpiresMs > 0 && a.opt.Now().UnixMilli() > p.ExpiresMs {
		_ = os.Remove(a.path(pendingAccessFile))
		return p, false
	}
	return p, true
}

// AbandonAccess removes the access request that waits on this device (S-52: the user starts again). The network
// ends the request at its time.
func (a *Agent) AbandonAccess() { _ = os.Remove(a.path(pendingAccessFile)) }

// ResumeAccess continues the access request that waits (plan 40 §3.4): the chain of its descriptor again, the signing
// key of the device, the polls until an approver decided; after the approval, the state of the device.
func (a *Agent) ResumeAccess(ctx context.Context, interval time.Duration) (*apiv1.EnrollResponse, error) {
	p, ok := a.Pending()
	if !ok {
		return nil, errors.New("agent: no access request waits")
	}
	sd, err := joindesc.Parse(p.Descriptor)
	if err != nil {
		return nil, err
	}
	d, err := joindesc.Peek(sd)
	if err != nil {
		return nil, err
	}
	chain, err := fetchChain(ctx, d)
	if err != nil {
		return nil, err
	}
	if _, err := joindesc.Verify(sd, chain, a.opt.Now()); err != nil {
		return nil, err
	}
	signer, err := a.keys.Signer(SlotCurrent)
	if err != nil {
		return nil, err
	}
	a.sign = signer
	r, err := a.pollAccess(ctx, d, p.RequestID, interval)
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			_ = os.Remove(a.path(pendingAccessFile))
		}
		return nil, err
	}
	_ = os.Remove(a.path(pendingAccessFile))
	return a.joined(r, d, chain, p.Name)
}
