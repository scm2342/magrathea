package server

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// ListSettings returns the settings of all layers and, for a device, its effective settings (plans/24).
func (a *adminService) ListSettings(ctx context.Context, req *connect.Request[apiv1.ListSettingsRequest]) (*connect.Response[apiv1.ListSettingsResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListSettingsResponse{}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT s.layer, s.target_id, coalesce(p.name, g.name, d.name, ''), s.key,
			s.value, s.rule, s.priority
		FROM settings s LEFT JOIN profiles p ON s.layer = 'profile' AND p.id = s.target_id
			LEFT JOIN groups g ON s.layer = 'group' AND g.id = s.target_id
			LEFT JOIN devices d ON s.layer = 'device' AND d.id = s.target_id
		WHERE s.network_id = ? ORDER BY CASE s.layer WHEN 'network' THEN 0 WHEN 'profile' THEN 1 WHEN 'group' THEN 2 ELSE 3 END,
			3, s.key`, n.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		e := &apiv1.SettingEntry{}
		if err := rows.Scan(&e.Layer, &e.TargetId, &e.TargetName, &e.Key, &e.Value, &e.Rule, &e.Priority); err != nil {
			rows.Close()
			return nil, err
		}
		resp.Entries = append(resp.Entries, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if req.Msg.GetDevice() == "" {
		return connect.NewResponse(resp), nil
	}
	var id string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM devices WHERE network_id = ? AND name = ? AND state <> 'revoked'`,
		n.id, req.Msg.GetDevice()).Scan(&id); err != nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no device "+req.Msg.GetDevice()))
	}
	d, err := loadDevice(ctx, s.cfg.State, id)
	if err != nil {
		return nil, err
	}
	src, err := statemodel.LoadSettings(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	eff, conflicts := settings.Resolve(src.Entries(d.id, d.profile, d.groups))
	for _, def := range settings.Catalogue {
		e := eff[def.Key]
		resp.Effective = append(resp.Effective, &apiv1.Setting{Key: e.Key, Value: e.Value, Rule: e.Rule, Source: e.Source})
	}
	resp.Conflicts = conflicts
	return connect.NewResponse(resp), nil
}
