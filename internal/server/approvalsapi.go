package server

// The API of the approval requirements (release 0.38, plan 50): the active table, a lowering that waits, and the
// classes that the network can not satisfy, for each user with a role. The changes are change sets (operations 88
// and 89).

import (
	"context"
	"database/sql"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

func (a *adminService) GetApprovals(ctx context.Context, _ *connect.Request[apiv1.GetApprovalsRequest]) (*connect.Response[apiv1.GetApprovalsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := Approvals(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// Approvals is the status of the approval requirements from the state (the API, and the frontends of a node).
func Approvals(ctx context.Context, q *sql.DB, networkID string) (*apiv1.GetApprovalsResponse, error) {
	active, err := fsm.ApprovalTable(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetApprovalsResponse{Active: active}
	if resp.Pending, resp.PendingUntilMs, resp.PendingChangeSetId, err = fsm.PendingLowering(ctx, q, networkID); err != nil {
		return nil, err
	}
	if resp.Problems, err = fsm.ApprovalProblems(ctx, q, networkID); err != nil {
		return nil, err
	}
	if resp.Enabled, err = fsm.FeatureOn(ctx, q, fsm.FeatureApprovals); err != nil {
		return nil, err
	}
	return resp, nil
}
