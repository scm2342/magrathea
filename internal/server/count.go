package server

import (
	"context"
	"errors"
	"slices"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

// CountWaiting gives the counts of the badge (plan 67 B7, question 586) with two queries, not the lists: the waiting
// devices (pending and quarantined) with the visibility of ListDevices, and the proposed change sets without a
// decision of the caller with the visibility of ListChangeSets (the rule of admin.Decoded.WaitsFor).
func (a *adminService) CountWaiting(ctx context.Context, _ *connect.Request[apiv1.CountWaitingRequest]) (*connect.Response[apiv1.CountWaitingResponse], error) {
	s := a.s
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureCountWaiting); err != nil || !on {
		if err != nil {
			return nil, err
		}
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("not all server nodes have the count call yet"))
	}
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	roles, err := column(ctx, s.cfg.State, `SELECT role FROM acting_roles WHERE user_id = ?`, sess.GetUserId())
	if err != nil {
		return nil, err
	}
	full := slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(readRoles, r) })
	out := &apiv1.CountWaitingResponse{}
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM devices
		WHERE state IN ('pending', 'quarantined') AND (? OR owner_user_id = ?)`, full, sess.GetUserId()).
		Scan(&out.WaitingDevices); err != nil {
		return nil, err
	}
	user, all, err := s.changeSetReader(ctx)
	if err != nil {
		return nil, err
	}
	// The state "proposed" of changeSetState: not expired, and the base revision is the current revision.
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM change_sets c
		WHERE c.state = 'proposed' AND c.expires_ms > ?
		AND c.base_revision = (SELECT max(number) FROM revisions)
		AND (? OR c.author_user_id = ?)
		AND NOT EXISTS (SELECT 1 FROM change_set_approvals p WHERE p.change_set_id = c.id AND p.user_id = ?)`,
		s.cfg.Now().UnixMilli(), all, user, user).Scan(&out.ProposalsForYou); err != nil {
		return nil, err
	}
	return connect.NewResponse(out), nil
}
