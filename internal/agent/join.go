package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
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
}

// ErrNotConfirmed means that the user did not confirm the network.
var ErrNotConfirmed = errors.New("agent: the enrollment was not confirmed")

// Join verifies the descriptor in text, asks confirm, makes the keys and enrolls the device as name.
func (a *Agent) Join(ctx context.Context, text, name, platform string, confirm func(Confirmation) bool) (*apiv1.EnrollResponse, error) {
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
	// The manifest chain from an endpoint of the descriptor (TLS with its pins). Version 1 must match the
	// fingerprint; then the descriptor is verified against the chain (plans/16).
	var chain *manifest.Chain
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
		if chain, err = manifest.New(ms[0], d.GetNetworkFingerprint()); err != nil {
			return nil, err
		}
		for _, m := range ms[1:] {
			if err := chain.Append(m); err != nil {
				return nil, err
			}
		}
		break
	}
	if chain == nil {
		return nil, fmt.Errorf("agent: no endpoint of the descriptor answered: %v", lastErr)
	}
	v, err := joindesc.Verify(sd, chain, a.opt.Now())
	if err != nil {
		return nil, err
	}
	if !confirm(Confirmation{NetworkName: d.GetNetworkName(), Fingerprint: d.GetNetworkFingerprint(), RootKey: v.RootKey,
		Endpoints: d.GetEndpoints()}) {
		return nil, ErrNotConfirmed
	}

	// Keys: the private keys never leave the device (plans/03).
	for _, dir := range []string{"keys", "trust/manifests"} {
		if err := os.MkdirAll(a.path(dir), 0o750); err != nil {
			return nil, err
		}
	}
	nebPub, signer, err := newKeys(a.path("keys"))
	if err != nil {
		return nil, err
	}
	pub := signer.Public().Key
	a.sign = signer

	th := sha256.Sum256([]byte(d.GetToken()))
	body, err := sign.SignMessage(sign.PurposeEnroll, &apiv1.EnrollBody{Version: 1, NetworkFingerprint: d.GetNetworkFingerprint(),
		TokenHash: th[:], DeviceName: name, Platform: platform, NebulaPubkey: nebPub, SigningPubkey: pub,
		TimeMs: a.opt.Now().UnixMilli()}, a.sign)
	if err != nil {
		return nil, err
	}
	var resp *connect.Response[apiv1.EnrollResponse]
	for _, ep := range d.GetEndpoints() {
		c := apiv1connect.NewEnrollServiceClient(apiclient.New(d.GetPins(), nil, ""), ep)
		resp, err = c.Enroll(ctx, connect.NewRequest(&apiv1.EnrollRequest{Token: d.GetToken(), Body: body}))
		if err == nil || connect.CodeOf(err) != connect.CodeUnavailable {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("agent: enrollment: %w", err)
	}
	r := resp.Msg

	a.chain = chain
	a.state = &State{DeviceID: r.GetDeviceId(), DeviceName: name, NetworkName: d.GetNetworkName(),
		Fingerprint: hex.EncodeToString(d.GetNetworkFingerprint()), NodeID: d.GetIssuerNodeId(), Endpoints: d.GetEndpoints(),
		Pins: d.GetPins(), DeviceState: stateName(r.GetState()), APIPort: apiPort(d.GetEndpoints()),
		KeysCreatedMs: a.opt.Now().UnixMilli()}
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

func stateName(s apiv1.DeviceState) string {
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

// client calls the API of the node: first through the overlay (the lighthouse addresses of the current
// configuration; Phase 1: the server nodes), then through the underlay endpoints (HTTPS fallback, plans/02).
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

func (c *client) bases() []string {
	var out []string
	if b := c.a.currentBundle(); b != nil {
		var cfg struct {
			Lighthouse struct {
				Hosts []string `yaml:"hosts"`
			} `yaml:"lighthouse"`
		}
		if yaml.Unmarshal(b.GetNebulaConfig(), &cfg) == nil {
			for _, h := range cfg.Lighthouse.Hosts {
				out = append(out, "https://"+net.JoinHostPort(h, strconv.Itoa(c.a.state.APIPort)))
			}
		}
	}
	return append(out, c.a.state.Endpoints...)
}

func (c *client) http(base string) *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := c.https[base]
	if h == nil {
		s := c.signer
		if s == nil {
			s = c.a.signer()
		}
		h = apiclient.NewWithClock(c.a.state.Pins, s, c.a.state.NodeID, c.osUser, c.session, &c.a.clock)
		c.https[base] = h
	}
	return h
}

// callTimeout is the deadline of one call of the agent when the caller has none (the long-poll has its own): a
// request on a connection that died without a close must not wait forever (08 G4).
var callTimeout = 30 * time.Second

// agentCall runs fn with the AgentService of each base until one answers. The next base is tried when the
// connection failed (also a connect timeout), but not when the caller's context ended or the node answered.
func (c *client) agentCall(ctx context.Context, fn func(context.Context, apiv1connect.AgentServiceClient) error) error {
	var err error
	for _, base := range c.bases() {
		cctx, cancel := ctx, context.CancelFunc(func() {})
		if _, ok := ctx.Deadline(); !ok {
			cctx, cancel = context.WithTimeout(ctx, callTimeout)
		}
		err = fn(cctx, apiv1connect.NewAgentServiceClient(c.http(base), base))
		cancel()
		if !retryable(ctx, err) {
			return err
		}
	}
	return err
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
	var err error
	for _, base := range c.bases() {
		err = fn(c.http(base), base)
		if !retryable(ctx, err) {
			return err
		}
	}
	return err
}

// Identity is the identity of the enrolled device: its signing key, its device ID and the network ID of the
// verified manifest chain.
func (a *Agent) Identity() (signer sign.Signer, deviceID, networkID string) {
	return a.signer(), a.state.DeviceID, a.chain.Current().GetNetworkId()
}
