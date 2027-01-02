package server

// The statements of the device keys for the proof of the device ID (release 0.60, plan 79 §4.11, ADR-0105 item 11):
// the voters sign them in the round of the entitlements (entitlements.go); the device reads the statements on its own
// key here and puts them into its proof.

import (
	"context"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
)

// GetOwnKeyStatements returns the statements of the voters of the current manifest on the current key of the device
// of the request, and the voters without one. A device that is not active or in the scope of no gatekeeper gets no
// statement.
func (a *agentService) GetOwnKeyStatements(ctx context.Context, _ *connect.Request[apiv1.GetOwnKeyStatementsRequest]) (*connect.Response[apiv1.GetOwnKeyStatementsResponse], error) {
	s := a.s
	id := deviceFrom(ctx).id
	chain, err := s.currentChain(ctx)
	if err != nil {
		return nil, err
	}
	stored, err := fsm.DeviceKeyStatements(ctx, s.cfg.State, id, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetOwnKeyStatementsResponse{}
	for _, n := range chain.Current().GetNodes() {
		if n.GetRole() != signv1.ManifestNode_ROLE_VOTER {
			continue
		}
		// Only a statement of the current vote key of the voter counts (as in the verifier).
		st := stored[n.GetId()]
		if st != nil && sign.VerifyAll(sign.PurposeDeviceKey, st, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
			Key: manifest.VoteKey(n)}) == nil {
			resp.Statements = append(resp.Statements, st)
			continue
		}
		resp.MissingVoters = append(resp.MissingVoters, n.GetName())
	}
	return connect.NewResponse(resp), nil
}
