package admin

// The proposer (release 0.40, plan 43 §6): the token MGP1:… of a CI job, and a client that calls the ConfigService
// with signed requests of the key of the token. The client checks the manifest chain from the fingerprint of the token
// (as an agent before a join) and uses only the pins of the token.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
)

// DefaultProposerLife is the default expiry of a proposer (plan 43 §6.1; the state machine permits at most 365 days).
const DefaultProposerLife = 90 * 24 * time.Hour

// proposerPrefix is the prefix of the text of a proposer token.
const proposerPrefix = "MGP1:"

// The environment variables of the token (plan 43, the review of 2026-12-05): the file first.
const (
	EnvProposerTokenFile = "MAGRATHEA_PROPOSER_TOKEN_FILE"
	EnvProposerToken     = "MAGRATHEA_PROPOSER_TOKEN"
)

// NewProposerSeed makes the seed of a new proposer and its public key.
func NewProposerSeed() (seed, pub []byte, err error) {
	seed = make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	return seed, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

// EncodeProposerToken is the text of a token.
func EncodeProposerToken(t *apiv1.ProposerToken) (string, error) {
	b, err := proto.Marshal(t)
	if err != nil {
		return "", err
	}
	return proposerPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseProposerToken reads the text of a token.
func ParseProposerToken(text string) (*apiv1.ProposerToken, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(text), proposerPrefix)
	if !ok {
		return nil, errors.New("admin: not a proposer token (MGP1:…)")
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return nil, fmt.Errorf("admin: the proposer token: %w", err)
	}
	t := &apiv1.ProposerToken{}
	if err := proto.Unmarshal(b, t); err != nil {
		return nil, fmt.Errorf("admin: the proposer token: %w", err)
	}
	if t.GetVersion() != 1 || len(t.GetSeed()) != ed25519.SeedSize || !ids.Valid(ids.Proposer, t.GetProposerId()) ||
		len(t.GetNetworkFingerprint()) != 32 || len(t.GetTargets()) == 0 {
		return nil, errors.New("admin: the proposer token is not complete")
	}
	return t, nil
}

// ProposerTokenFromEnv reads the token of the environment (the file first); ok is false without one.
func ProposerTokenFromEnv() (*apiv1.ProposerToken, bool, error) {
	text := os.Getenv(EnvProposerToken)
	if f := os.Getenv(EnvProposerTokenFile); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, true, fmt.Errorf("admin: %s: %w", EnvProposerTokenFile, err)
		}
		text = string(b)
	}
	if text == "" {
		return nil, false, nil
	}
	t, err := ParseProposerToken(text)
	return t, true, err
}

// proposerDevice is the Device of a proposer: signed requests with the key of the token, no agent.
type proposerDevice struct {
	tok    *apiv1.ProposerToken
	signer sign.Signer
}

var errProposer = errors.New("admin: a proposer token can only export, plan and propose documents (magrathea config)")

func (p *proposerDevice) Identity(context.Context) (string, string, string, error) {
	return "", p.tok.GetNetworkId(), "", nil
}

func (p *proposerDevice) Call(ctx context.Context, _ string, fn func(h *http.Client, base string) error) error {
	var err error
	for _, t := range p.tok.GetTargets() {
		h := apiclient.New(t.GetPins(), p.signer, t.GetNodeId())
		if err = fn(h, t.GetBase()); err == nil || connect.CodeOf(err) != connect.CodeUnavailable {
			return err
		}
	}
	return err
}

func (p *proposerDevice) Sign(_ context.Context, purpose sign.Purpose, msg proto.Message, _ *signv1.Signed) (*signv1.Signed, error) {
	return sign.SignMessage(purpose, msg, p.signer)
}

func (p *proposerDevice) Status(context.Context) (*localv1.GetStatusResponse, error) {
	return nil, errProposer
}
func (p *proposerDevice) SetExit(context.Context, string) (*localv1.LocalExit, error) {
	return nil, errProposer
}
func (p *proposerDevice) CloseTunnel(context.Context, string, bool) ([]string, error) {
	return nil, errProposer
}
func (p *proposerDevice) SetConnected(context.Context, bool) error { return errProposer }
func (p *proposerDevice) Forget(context.Context, string, bool) (*localv1.ForgetResponse, error) {
	return nil, errProposer
}
func (p *proposerDevice) Debug(context.Context) (*localv1.GetDebugResponse, error) {
	return nil, errProposer
}
func (p *proposerDevice) SetDebug(context.Context, *localv1.SetDebugRequest) (*localv1.GetDebugResponse, error) {
	return nil, errProposer
}
func (p *proposerDevice) CredentialKey(context.Context) (*[32]byte, error) { return nil, errProposer }

// NewProposerClient is a client of the proposer of the token: it checks the manifest chain of a target from the
// fingerprint of the token first (TLS with the pins of the token).
func NewProposerClient(ctx context.Context, tok *apiv1.ProposerToken) (*Client, error) {
	var lastErr error
	var targets []*apiv1.ProposerTarget
	verified := false
	for _, t := range tok.GetTargets() {
		c := apiv1connect.NewEnrollServiceClient(apiclient.New(t.GetPins(), nil, ""), t.GetBase())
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
		chain, err := manifest.New(ms[0], tok.GetNetworkFingerprint())
		if err != nil {
			return nil, fmt.Errorf("admin: the manifests of the network of the token: %w", err)
		}
		// S-229 (SR-2026-12-09b): the whole chain; then only the nodes of the current manifest, with its pins.
		for _, m := range ms[1:] {
			if err := chain.Append(m); err != nil {
				return nil, fmt.Errorf("admin: the manifests of the network of the token: %w", err)
			}
		}
		if chain.Current().GetNetworkId() != tok.GetNetworkId() {
			return nil, errors.New("admin: the token names another network than its fingerprint")
		}
		targets = proposerTargets(chain.Current(), tok.GetTargets())
		verified = true
		break
	}
	if !verified {
		return nil, fmt.Errorf("admin: no server node of the token answered: %v", lastErr)
	}
	if len(targets) == 0 {
		return nil, errors.New("admin: no server node of the token is in the current manifest: make a new token")
	}
	use := proto.Clone(tok).(*apiv1.ProposerToken)
	use.Targets = targets
	dev := &proposerDevice{tok: use, signer: sign.NewEd25519Signer(ed25519.NewKeyFromSeed(tok.GetSeed()))}
	return &Client{dev: dev, networkID: tok.GetNetworkId(), proposerID: tok.GetProposerId(), Now: time.Now}, nil
}

// proposerTargets are the targets of the token whose node is in the manifest, with the pin of the manifest (S-229): a
// removed node, or a pin of the token that the manifest does not have, is not trusted.
func proposerTargets(m *signv1.Manifest, targets []*apiv1.ProposerTarget) []*apiv1.ProposerTarget {
	var out []*apiv1.ProposerTarget
	for _, t := range targets {
		for _, n := range m.GetNodes() {
			if n.GetId() == t.GetNodeId() && len(n.GetTlsSpkiHash()) > 0 {
				out = append(out, &apiv1.ProposerTarget{NodeId: t.GetNodeId(), Base: t.GetBase(), Pins: [][]byte{n.GetTlsSpkiHash()}})
			}
		}
	}
	return out
}

// Proposer is the ID of the proposer of the client ("": a user).
func (c *Client) Proposer() string { return c.proposerID }

// ProposalState is the state of an own change set (ConfigService.GetProposal: a user or a proposer).
func (c *Client) ProposalState(ctx context.Context, id string) (*apiv1.GetProposalResponse, error) {
	var out *apiv1.GetProposalResponse
	err := c.config(ctx, func(s apiv1connect.ConfigServiceClient) error {
		r, err := s.GetProposal(ctx, connect.NewRequest(&apiv1.GetProposalRequest{ChangeSetId: id}))
		if err == nil {
			out = r.Msg
		}
		return err
	})
	return out, err
}

// WithdrawProposal withdraws an own open proposal of the proposer of the client: a rejection signed by its key.
func (c *Client) WithdrawProposal(ctx context.Context, id string) error {
	if c.proposerID == "" {
		return errors.New("admin: a user withdraws with magrathea change reject")
	}
	st, err := c.ProposalState(ctx, id)
	if err != nil {
		return err
	}
	ap, err := c.dev.Sign(ctx, sign.PurposeApproval, &raftv1.Approval{Version: 1, ChangeSetHash: st.GetChangeSetHash(),
		BaseRevision: st.GetBaseRevision(), Decision: raftv1.Approval_DECISION_REJECT, ProposerId: c.proposerID,
		TimeMs: c.Now().UnixMilli()}, nil)
	if err != nil {
		return err
	}
	return c.config(ctx, func(s apiv1connect.ConfigServiceClient) error {
		_, err := s.Withdraw(ctx, connect.NewRequest(&apiv1.WithdrawRequest{Approval: ap}))
		return err
	})
}

// Proposers lists the proposers of the network.
func (c *Client) Proposers(ctx context.Context) ([]*apiv1.Proposer, error) {
	var out []*apiv1.Proposer
	err := c.config(ctx, func(s apiv1connect.ConfigServiceClient) error {
		r, err := s.ListProposers(ctx, connect.NewRequest(&apiv1.ListProposersRequest{}))
		if err == nil {
			out = r.Msg.GetProposers()
		}
		return err
	})
	return out, err
}

// ProposerTargets are the network fingerprint and the API targets of the agent of this device (the content of a new
// proposer token): the agent checked the chain of the fingerprint.
func (c *Client) ProposerTargets(ctx context.Context) ([]byte, []*apiv1.ProposerTarget, error) {
	l, ok := c.dev.(interface {
		Local() localv1connect.LocalAgentServiceClient
	})
	if !ok {
		return nil, nil, errors.New("admin: a proposer token needs the agent socket")
	}
	r, err := l.Local().GetIdentity(ctx, connect.NewRequest(&localv1.GetIdentityRequest{}))
	if err != nil {
		return nil, nil, err
	}
	if len(r.Msg.GetNetworkFingerprint()) != 32 {
		return nil, nil, errors.New("admin: the agent of this device is older than release 0.40: update it first")
	}
	return r.Msg.GetNetworkFingerprint(), tokenTargets(r.Msg.GetTargets()), nil
}

// tokenTargets are the targets of a proposer token (S-240, SR-2026-12-09b): the underlay endpoints first, the overlay
// addresses last: a CI job is often outside the overlay, and an overlay address waits for its timeout there.
func tokenTargets(ts []*localv1.Target) []*apiv1.ProposerTarget {
	var under, over []*apiv1.ProposerTarget
	for _, t := range ts {
		p := &apiv1.ProposerTarget{NodeId: t.GetNodeId(), Base: t.GetBase(), Pins: t.GetPins()}
		if t.GetOverlay() {
			over = append(over, p)
		} else {
			under = append(under, p)
		}
	}
	return append(under, over...)
}

// NetworkID is the network of the client.
func (c *Client) NetworkID() string { return c.networkID }

// AuthorText is the author of a change set for a review (plan 43 §9): the login of a user, or a proposer with its name
// and the user who made it (proposers: the list of the network; nil or unknown: the ID).
func AuthorText(cs *raftv1.ChangeSet, login func(string) string, proposers []*apiv1.Proposer) string {
	id := cs.GetProposerId()
	if id == "" {
		return login(cs.GetAuthorUserId())
	}
	return ProposerText(id, proposers)
}

// ApproverText is the user of an approval, or the proposer of a withdrawal.
func ApproverText(ap *raftv1.Approval, login func(string) string, proposers []*apiv1.Proposer) string {
	if id := ap.GetProposerId(); id != "" {
		return ProposerText(id, proposers)
	}
	return login(ap.GetUserId())
}

// ProposerText is "the proposer <name> (<ID>, made by <login>)", or with the ID only.
func ProposerText(id string, proposers []*apiv1.Proposer) string {
	for _, p := range proposers {
		if p.GetId() == id {
			return fmt.Sprintf("the proposer %s (%s, made by %s)", p.GetName(), id, p.GetCreatedBy())
		}
	}
	return "the proposer " + id
}

// DocumentText is the network document of a change set ("": not a document): the hash and the object types.
func DocumentText(cs *raftv1.ChangeSet) string {
	h := cs.GetDocumentHash()
	if len(h) == 0 {
		return ""
	}
	return fmt.Sprintf("network document %x…, object types %s", h[:min(8, len(h))], strings.Join(cs.GetDocumentTypes(), ", "))
}

// RolesText is the roles of the user, each with its state when it does not act (plan 47 §7): "admin (lapsed)".
func RolesText(u *apiv1.User, sep string) string {
	out := make([]string, 0, len(u.GetRoles()))
	for _, r := range u.GetRoles() {
		if st := u.GetRoleStates()[r]; st != "" {
			r += " (" + st + ")"
		}
		out = append(out, r)
	}
	return strings.Join(out, sep)
}
