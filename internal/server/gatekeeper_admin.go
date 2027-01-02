package server

// The read view of the gatekeepers for the admins (release 0.60, plan 79 §4.10): the settings, the state, the counts
// of the brake, the held entries and the exemptions of the devices. Never a key.

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

// exemptionShownMs is how long an ended exemption stays in the list (the state keeps it 30 days for the alert of a
// repeated exemption).
const exemptionShownMs = 30 * 86400_000

// ListGatekeepers gives the gatekeepers and the exemptions of the network (the reading roles).
func (a *adminService) ListGatekeepers(ctx context.Context, _ *connect.Request[apiv1.ListGatekeepersRequest]) (*connect.Response[apiv1.ListGatekeepersResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	resp := &apiv1.ListGatekeepersResponse{}
	on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureGatekeeper)
	if err != nil {
		return nil, err
	}
	resp.Enabled = on
	if resp.StateTimeMs, err = fsm.StateTime(ctx, s.cfg.State); err != nil {
		return nil, err
	}
	if !on { // a node before the gate has the order of 0.59: it does not read the tables of the gatekeepers
		return connect.NewResponse(resp), nil
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT g.id, g.name, g.scope_kind, g.scope_id,
		coalesce(gr.name, p.name, ''), g.mode, g.fresh_ms, g.grace_ms, g.join_grace_ms, g.brake_count, g.brake_percent,
		g.window_count, g.window_percent, g.presence, g.help, g.expires_ms, coalesce(u.login, ''), g.created_ms,
		coalesce(g.revoked_ms, 0), coalesce(g.paused_ms, 0), coalesce(g.braked_ms, 0),
		coalesce(g.required_stopped_ms, 0), g.last_time_ms, g.key_id,
		(SELECT count(*) FROM device_restrictions r JOIN gatekeeper_scope c ON c.gatekeeper_id = r.gatekeeper_id
			AND c.device_id = r.device_id WHERE r.gatekeeper_id = g.id)
		FROM gatekeepers g LEFT JOIN groups gr ON g.scope_kind = 'group' AND gr.id = g.scope_id
		LEFT JOIN profiles p ON g.scope_kind = 'profile' AND p.id = g.scope_id
		LEFT JOIN users u ON u.id = g.created_by WHERE g.network_id = ? ORDER BY g.name`, n.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		g := &apiv1.GatekeeperInfo{Settings: &raftv1.GatekeeperSettings{}}
		st := g.Settings
		if err := rows.Scan(&g.Id, &g.Name, &st.ScopeKind, &st.ScopeId, &g.ScopeName, &st.Mode, &st.FreshMs,
			&st.GraceMs, &st.JoinGraceMs, &st.BrakeCount, &st.BrakePercent, &st.WindowCount, &st.WindowPercent,
			&st.Presence, &st.Help, &st.ExpiresMs, &g.CreatedBy, &g.CreatedMs, &g.RevokedMs, &g.PausedMs, &g.BrakedMs,
			&g.RequiredStoppedMs, &g.LastTimeMs, &g.KeyId, &g.Causes); err != nil {
			rows.Close()
			return nil, err
		}
		resp.Gatekeepers = append(resp.Gatekeepers, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, g := range resp.Gatekeepers {
		if g.GetRevokedMs() == 0 {
			b, err := fsm.GatekeeperBrakeOf(ctx, s.cfg.State, n.id, g.GetId(), resp.GetStateTimeMs())
			if err != nil {
				return nil, err
			}
			g.BrakeHour, g.BrakeHourLimit, g.BrakeWindow, g.BrakeWindowLimit = uint32(b.Hour), uint32(b.HourLimit),
				uint32(b.Window), uint32(b.WindowLimit)
			g.NetworkWindow, g.NetworkWindowLimit, g.ScopeDevices = uint32(b.Network), uint32(b.NetworkLimit),
				uint32(b.Scope)
		}
		if g.Held, err = gatekeeperHeldList(ctx, s.cfg.State, g.GetId()); err != nil {
			return nil, err
		}
		if err := gatekeeperDestinationList(ctx, s.cfg.State, g); err != nil {
			return nil, err
		}
	}
	if resp.Exemptions, err = exemptionList(ctx, s.cfg.State, n.id, resp.GetStateTimeMs()); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// gatekeeperHeldList is the list of the held entries of a gatekeeper.
func gatekeeperHeldList(ctx context.Context, q querier, id string) ([]*apiv1.HeldVerdict, error) {
	rows, err := q.QueryContext(ctx, `SELECT h.device_id, coalesce(d.name, ''), h.held_ms, h.reason, h.text, h.end_ms
		FROM gatekeeper_held h LEFT JOIN devices d ON d.id = h.device_id WHERE h.gatekeeper_id = ?
		ORDER BY h.held_ms, h.device_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*apiv1.HeldVerdict
	for rows.Next() {
		h := &apiv1.HeldVerdict{}
		if err := rows.Scan(&h.DeviceId, &h.DeviceName, &h.HeldMs, &h.Reason, &h.Text, &h.EndMs); err != nil {
			return nil, err
		}
		h.Missing = h.GetReason() == "" // a restrict always has a reason (plan 79 step d)
		out = append(out, h)
	}
	return out, rows.Err()
}

// gatekeeperDestinationList reads the destinations for the repair of a gatekeeper into its settings, with their names:
// the name of the device, or <cluster>/<namespace>/<service> of a Kubernetes Service; empty when the target is gone (a
// revoked device or a removed Service).
func gatekeeperDestinationList(ctx context.Context, q querier, g *apiv1.GatekeeperInfo) error {
	rows, err := q.QueryContext(ctx, `SELECT t.target_kind, t.target_id, t.proto, t.ports,
		coalesce(d.name, k.name || '/' || p.namespace || '/' || p.service, '')
		FROM gatekeeper_destinations t
		LEFT JOIN devices d ON t.target_kind = 'device' AND d.id = t.target_id AND d.state <> 'revoked'
		LEFT JOIN k8s_publications p ON t.target_kind = 'k8s-service' AND p.id = t.target_id
		LEFT JOIN k8s_clusters k ON k.id = p.cluster_id
		WHERE t.gatekeeper_id = ? ORDER BY 5, t.target_id, t.proto`, g.GetId())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		d := &raftv1.GatekeeperDestination{}
		var ports, name string
		if err := rows.Scan(&d.TargetKind, &d.TargetId, &d.Proto, &ports, &name); err != nil {
			return err
		}
		for _, p := range strings.Split(ports, ",") {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil {
				return fmt.Errorf("the destination %s of the gatekeeper %s: the port %q: %w", d.GetTargetId(), g.GetName(), p, err)
			}
			d.Ports = append(d.Ports, uint32(n))
		}
		g.Settings.Destinations = append(g.Settings.Destinations, d)
		g.DestinationNames = append(g.DestinationNames, name)
	}
	return rows.Err()
}

// exemptionList is the list of the exemptions of the network of the last 30 days; active compares the end with the
// time of the last consent step (the view device_exempt).
func exemptionList(ctx context.Context, q querier, networkID string, now int64) ([]*apiv1.DeviceExemption, error) {
	rows, err := q.QueryContext(ctx, `SELECT e.device_id, d.name, e.until_ms, coalesce(u.login, e.by_user), e.reason,
		e.count_30d, e.device_id IN (SELECT device_id FROM device_exempt) FROM device_exemptions e
		JOIN devices d ON d.id = e.device_id LEFT JOIN users u ON u.id = e.by_user
		WHERE d.network_id = ? AND e.until_ms > ? ORDER BY d.name, d.id`, networkID, now-exemptionShownMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*apiv1.DeviceExemption
	for rows.Next() {
		e := &apiv1.DeviceExemption{}
		var active sql.NullBool
		if err := rows.Scan(&e.DeviceId, &e.DeviceName, &e.UntilMs, &e.By, &e.Reason, &e.Recent, &active); err != nil {
			return nil, err
		}
		e.Active = active.Bool
		out = append(out, e)
	}
	return out, rows.Err()
}
