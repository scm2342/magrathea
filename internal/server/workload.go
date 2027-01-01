package server

// The workload classes of dark services (release 0.58, plan 73 §12): the read view of the admins.

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

// ListWorkloadClasses returns the classes with the number of their instances and their open tokens.
func (a *adminService) ListWorkloadClasses(ctx context.Context, _ *connect.Request[apiv1.ListWorkloadClassesRequest]) (*connect.Response[apiv1.ListWorkloadClassesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	ids, err := column(ctx, s.cfg.State, `SELECT id FROM workload_classes ORDER BY name`)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListWorkloadClassesResponse{}
	now := s.cfg.Now().UnixMilli()
	snap, err := s.config(ctx) // plan 74 step f: the effective identity of the caller
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		c, err := fsm.WorkloadClassOf(ctx, s.cfg.State, id)
		if err != nil || c == nil {
			return nil, cmpErr(err, connect.NewError(connect.CodeAborted, errors.New("the class changed")))
		}
		info := &apiv1.WorkloadClassInfo{Class: c}
		info.IdentityState, info.IdentityWaits = identityOf(snap.workloadIdentity, id)
		if st, ok := snap.workloadIdentity[id]; ok { // plan 77 §4.3: the mode, its reason, the end of the warm-up
			info.IdentityMode, info.IdentityModeReason, info.IdentityCertFromMs = st.mode, st.modeReason, st.certFrom
		}
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT w.state, coalesce(p.name, ''), coalesce(k.name, ''),
			(SELECT count(*) FROM devices d WHERE d.owner_profile_id = w.profile_id AND d.state <> 'revoked')
			FROM workload_classes w LEFT JOIN profiles p ON p.id = w.profile_id
			LEFT JOIN k8s_clusters k ON k.id = w.k8s_cluster_id WHERE w.id = ?`, id).Scan(&info.State, &info.Profile,
			&info.K8SCluster, &info.Instances); err != nil {
			return nil, err
		}
		rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, instance, max_uses, uses, expires_ms, created_by,
			created_ms FROM workload_tokens WHERE class_id = ? AND revoked_ms IS NULL AND expires_ms > ?
			AND uses < max_uses ORDER BY id`, id, now)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			t := &apiv1.WorkloadTokenInfo{}
			if err := rows.Scan(&t.Id, &t.Instance, &t.MaxUses, &t.Uses, &t.ExpiresMs, &t.CreatedBy,
				&t.CreatedMs); err != nil {
				rows.Close()
				return nil, err
			}
			info.Tokens = append(info.Tokens, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		resp.Classes = append(resp.Classes, info)
	}
	return connect.NewResponse(resp), nil
}
