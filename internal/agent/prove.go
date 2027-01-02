package agent

// The proof of the device ID (release 0.60, plan 79 §4.11, ADR-0105 item 11): the agent signs, with the signing key
// of the device, a statement for another system (the audience) and adds the statements of the voters on its key. The
// user consents one time for each audience (the polkit action prove, as the action grant); the agent records the
// audience in its state. A user who did not join the host needs prove-other for each proof. The agent signs the
// purpose device-proof only here: never for the call Sign of the socket and never for a server node. Linux, macOS,
// Windows and BSD; not Android (the Go core has no socket).

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/textsafe"
	"github.com/scm2342/magrathea/pkg/deviceproof"
	"google.golang.org/protobuf/proto"
)

// maxProofAudiences is the largest number of audiences with the consent of the user.
const maxProofAudiences = 64

// ownKeyStatements returns the statements of the voters on the key of this device from a server node.
func (a *Agent) ownKeyStatements(ctx context.Context) (*apiv1.GetOwnKeyStatementsResponse, error) {
	if a.keyStatementsFn != nil {
		return a.keyStatementsFn(ctx)
	}
	var resp *apiv1.GetOwnKeyStatementsResponse
	err := a.newClient().agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		r, err := s.GetOwnKeyStatements(ctx, connect.NewRequest(&apiv1.GetOwnKeyStatementsRequest{}))
		if err == nil {
			resp = r.Msg
		}
		return err
	})
	return resp, err
}

// proveRight checks the right to consent to proofs for an audience or to withdraw it: the action prove (the own
// password); a user who did not join the host needs prove-other (the password of an admin), also in the socket group.
func (a *Agent) proveRight(ctx context.Context, interactive bool) error {
	if err := a.authorizeCall(ctx, actionProve, interactive); err != nil {
		return err
	}
	return a.proveOtherRight(ctx, interactive)
}

// proveOtherRight checks the action prove-other for a caller who is not root, not the user of the agent and not the user
// who joined the host. It is also for each proof with an earlier consent (S-675): the data of the proof links a key of
// the other system to this device, so the consent of the user who joined is not for the data of another user.
func (a *Agent) proveOtherRight(ctx context.Context, interactive bool) error {
	c, ok := ctx.Value(callerKey{}).(caller)
	if !ok {
		return errors.New("agent: unknown caller")
	}
	if a.privileged(c.localUser) || a.joinedBy(c.localUser) {
		return nil
	}
	return a.authorizeCall(ctx, actionProveOther, interactive)
}

// ProveDevice signs a proof of the device ID for the audience of the request.
func (l *localService) ProveDevice(ctx context.Context, req *connect.Request[localv1.ProveDeviceRequest]) (*connect.Response[localv1.ProveDeviceResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	a, m := l.a, req.Msg
	if err := deviceproof.CheckRequest(m.GetAudience(), m.GetData(), m.GetNonce()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	a.mu.RLock()
	active := a.state.DeviceState == "active"
	consented := slices.Contains(a.state.ProofAudiences, m.GetAudience())
	a.mu.RUnlock()
	if !active {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the device is not active: no proof"))
	}
	interactive := req.Header().Get(InteractiveHeader) == "1"
	if consented {
		if err := a.proveOtherRight(ctx, interactive); err != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
	} else {
		if !m.GetConsent() {
			return connect.NewResponse(&localv1.ProveDeviceResponse{ConsentNeeded: true}), nil
		}
		if err := a.proveRight(ctx, interactive); err != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		if err := a.addProofAudience(m.GetAudience()); err != nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		a.log.Info("consent to proofs of the device ID", "audience", m.GetAudience(), "caller", p)
	}
	st, err := a.ownKeyStatements(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.prove(m, st)
	if err != nil {
		return nil, err
	}
	if resp.GetProof() != "" {
		a.log.Info("proof of the device ID", "audience", m.GetAudience(), "caller", p)
	}
	return connect.NewResponse(resp), nil
}

// prove checks the statements of the server node against the chain of the agent and the own key, and signs the proof
// when a majority of the voters signed the key.
func (a *Agent) prove(m *localv1.ProveDeviceRequest, st *apiv1.GetOwnKeyStatementsResponse) (*localv1.ProveDeviceResponse, error) {
	signer := a.signer()
	a.mu.RLock()
	cur := a.chain.Current()
	deviceID, epoch := a.state.DeviceID, a.state.KeyEpoch
	a.mu.RUnlock()
	voters := map[sign.KeyID]string{}
	keys := sign.KeySet{}
	for _, n := range cur.GetNodes() {
		if n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			k := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: manifest.VoteKey(n)}
			keys[k.ID()], voters[k.ID()] = k, n.GetId()
		}
	}
	resp := &localv1.ProveDeviceResponse{Voters: uint32(len(voters))}
	var good []*signv1.Signed
	seen := map[string]bool{}
	for _, s := range st.GetStatements() {
		ids, err := sign.Verify(sign.PurposeDeviceKey, s, keys)
		ks := &signv1.DeviceKeyStatement{}
		if err != nil || len(ids) != 1 || proto.Unmarshal(s.GetBody(), ks) != nil || voters[ids[0]] != ks.GetVoterId() ||
			seen[ks.GetVoterId()] || ks.GetNetworkId() != cur.GetNetworkId() || ks.GetDeviceId() != deviceID ||
			ks.GetKeyEpoch() != epoch || !slices.Equal(ks.GetSigningPubkey(), signer.Public().Key) ||
			ks.GetValidUntilMs() <= a.opt.Now().Add(a.clock.Offset()).UnixMilli() {
			continue // not a valid statement on the current key of this device
		}
		seen[ks.GetVoterId()] = true
		good = append(good, s)
	}
	// S-681: the voters without a statement come from the manifest and the checked statements, not from the list of the
	// server node: its texts go to the terminal of the user.
	for _, n := range cur.GetNodes() {
		if n.GetRole() == signv1.ManifestNode_ROLE_VOTER && !seen[n.GetId()] {
			resp.MissingVoters = append(resp.MissingVoters, textsafe.Clean(n.GetName()))
		}
	}
	if need := sign.Majority(len(voters)); len(good) < need {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the key of this device has the "+
			"statements of %d of %d voters, the proof needs %d (the voters without one: %v; an older voter signs none, and a "+
			"device in the scope of no gatekeeper gets none)", len(good), len(voters), need, resp.GetMissingVoters()))
	}
	text, err := deviceproof.Make(signer, &signv1.DeviceProofBody{Version: deviceproof.Version,
		NetworkId: cur.GetNetworkId(), DeviceId: deviceID, KeyEpoch: epoch, Audience: m.GetAudience(), Data: m.GetData(),
		Nonce: m.GetNonce(), TimeMs: a.opt.Now().Add(a.clock.Offset()).UnixMilli()}, good)
	if err != nil {
		return nil, err
	}
	resp.Proof = text
	return resp, nil
}

// addProofAudience records the consent of the user for the audience.
func (a *Agent) addProofAudience(audience string) error {
	a.mu.Lock()
	if len(a.state.ProofAudiences) >= maxProofAudiences {
		a.mu.Unlock()
		return fmt.Errorf("the device has the consent for %d audiences (at most %d): withdraw one first "+
			"(magrathea device prove -forget <audience>)", len(a.state.ProofAudiences), maxProofAudiences)
	}
	a.state.ProofAudiences = append(a.state.ProofAudiences, audience)
	slices.Sort(a.state.ProofAudiences)
	a.mu.Unlock()
	return a.saveState()
}

// ForgetProofAudience withdraws the consent of the user for proofs for the audience.
func (l *localService) ForgetProofAudience(ctx context.Context, req *connect.Request[localv1.ForgetProofAudienceRequest]) (*connect.Response[localv1.ForgetProofAudienceResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	a := l.a
	if err := deviceproof.CheckAudience(req.Msg.GetAudience()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := a.proveRight(ctx, req.Header().Get(InteractiveHeader) == "1"); err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	a.mu.Lock()
	n := len(a.state.ProofAudiences)
	a.state.ProofAudiences = slices.DeleteFunc(a.state.ProofAudiences, func(s string) bool { return s == req.Msg.GetAudience() })
	removed := len(a.state.ProofAudiences) != n
	a.mu.Unlock()
	if removed {
		if err := a.saveState(); err != nil {
			return nil, err
		}
		a.log.Info("consent to proofs of the device ID withdrawn", "audience", req.Msg.GetAudience(), "caller", p)
	}
	return connect.NewResponse(&localv1.ForgetProofAudienceResponse{Removed: removed}), nil
}
