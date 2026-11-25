package server

import (
	"context"
	"slices"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/policy"
)

// exitModeRank orders the exit modes: the strongest offer of a device decides (plans/24).
var exitModeRank = map[string]int{"off": 0, "optional": 1, "default-on": 2, "required": 3}

type exitOfferRow struct {
	kind, target, mode, kill string
	exits                    []string // exit node IDs
	block                    bool
}

// exitOffers returns the exit node offer of each device (by device ID), and the device IDs of the exit nodes. A
// device gets the offers of its profile and of its groups: the settings of the strongest mode (on the same mode,
// the first by kind and ID), and the offered exit nodes of all these offers that the policy lets it use (out).
func exitOffers(ctx context.Context, q querier, networkID string, model *policy.Model, out *policy.Output) (
	map[string]*apiv1.ExitOffer, map[string]bool, error) {
	exitHosts := map[string]bool{}
	exitByID := map[string]policy.Exit{}
	rows, err := q.QueryContext(ctx, `SELECT id, name, device_id FROM exit_nodes WHERE network_id = ?`, networkID)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var id string
		var e policy.Exit
		if err := rows.Scan(&id, &e.Name, &e.HostID); err != nil {
			rows.Close()
			return nil, nil, err
		}
		exitByID[id] = e
	}
	rows.Close()
	for _, e := range model.Exits {
		exitHosts[e.HostID] = true
	}
	rows, err = q.QueryContext(ctx, `SELECT o.target_kind, o.target_id, coalesce(g.name, ''), o.mode, o.exit_node_ids,
			o.kill_switch, o.block_local_network
		FROM exit_offers o LEFT JOIN groups g ON o.target_kind = 'group' AND g.id = o.target_id AND g.deleted_ms IS NULL
		WHERE o.network_id = ? ORDER BY o.target_kind, o.target_id`, networkID)
	if err != nil {
		return nil, nil, err
	}
	byProfile, byGroup := map[string][]exitOfferRow{}, map[string][]exitOfferRow{}
	found := false
	for rows.Next() {
		var r exitOfferRow
		var group, exits string
		if err := rows.Scan(&r.kind, &r.target, &group, &r.mode, &exits, &r.kill, &r.block); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if exits != "" {
			r.exits = strings.Split(exits, "\n")
		}
		found = true
		if r.kind == "profile" {
			byProfile[r.target] = append(byProfile[r.target], r)
		} else if group != "" {
			byGroup[group] = append(byGroup[group], r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	offers := map[string]*apiv1.ExitOffer{}
	if !found {
		return offers, exitHosts, nil
	}
	profiles := map[string]string{}
	prow, err := q.QueryContext(ctx, `SELECT id, coalesce(owner_profile_id, '') FROM devices WHERE network_id = ? AND state = 'active'`, networkID)
	if err != nil {
		return nil, nil, err
	}
	for prow.Next() {
		var id, p string
		if err := prow.Scan(&id, &p); err != nil {
			prow.Close()
			return nil, nil, err
		}
		profiles[id] = p
	}
	prow.Close()
	ips := map[string]policy.Host{}
	for _, h := range model.Hosts {
		ips[h.ID] = h
	}
	for _, h := range model.Hosts {
		if !h.Operational || h.Device == "" {
			continue
		}
		var rs []exitOfferRow
		rs = append(rs, byProfile[profiles[h.ID]]...)
		for _, g := range h.Groups {
			rs = append(rs, byGroup[g]...)
		}
		if len(rs) == 0 {
			continue
		}
		best := rs[0]
		names := map[string]bool{}
		for _, r := range rs {
			if exitModeRank[r.mode] > exitModeRank[best.mode] {
				best = r
			}
			for _, id := range r.exits {
				if e, ok := exitByID[id]; ok {
					names[e.Name] = true
				}
			}
		}
		o := &apiv1.ExitOffer{Mode: best.mode, BlockLocalNetwork: best.block,
			KillSwitch: best.kill == "on" || (best.kill == "default" && best.mode == "required")}
		uses := out.ExitUses[h.ID]
		for _, e := range model.Exits {
			if !names[e.Name] || !slices.Contains(uses, e.Name) {
				continue
			}
			gw := ips[e.HostID]
			a := &apiv1.ExitNodeAddress{Name: e.Name}
			if gw.IP4.IsValid() {
				a.Ip4 = gw.IP4.String()
			}
			if gw.IP6.IsValid() {
				a.Ip6 = gw.IP6.String()
			}
			o.ExitNodes = append(o.ExitNodes, a)
		}
		if o.Mode != "off" && len(o.ExitNodes) == 0 {
			o.Mode, o.KillSwitch = "off", false
			o.Reason = "no offered exit node that the policy lets this device use (exit:<name>)"
		}
		offers[h.ID] = o
	}
	return offers, exitHosts, nil
}

// ListExitNodes returns the exit nodes and the offers (plans/24).
func (a *adminService) ListExitNodes(ctx context.Context, _ *connect.Request[apiv1.ListExitNodesRequest]) (*connect.Response[apiv1.ListExitNodesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListExitNodesResponse{}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT e.id, e.name, e.device_id, d.name, coalesce(u.login, ''), d.state
		FROM exit_nodes e JOIN devices d ON d.id = e.device_id LEFT JOIN users u ON u.id = d.owner_user_id
		WHERE e.network_id = ? ORDER BY e.name`, n.id)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for rows.Next() {
		e := &apiv1.ExitNode{}
		if err := rows.Scan(&e.Id, &e.Name, &e.DeviceId, &e.DeviceName, &e.Owner, &e.State); err != nil {
			rows.Close()
			return nil, err
		}
		names[e.GetId()] = e.GetName()
		resp.ExitNodes = append(resp.ExitNodes, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.cfg.State.QueryContext(ctx, `SELECT o.target_kind, o.target_id, coalesce(p.name, g.name, ''), o.mode,
			o.exit_node_ids, o.kill_switch, o.block_local_network
		FROM exit_offers o LEFT JOIN profiles p ON o.target_kind = 'profile' AND p.id = o.target_id
			LEFT JOIN groups g ON o.target_kind = 'group' AND g.id = o.target_id
		WHERE o.network_id = ? ORDER BY o.target_kind, 3`, n.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		o := &apiv1.ExitOfferInfo{}
		var exits string
		if err := rows.Scan(&o.TargetKind, &o.TargetId, &o.TargetName, &o.Mode, &exits, &o.KillSwitch, &o.BlockLocalNetwork); err != nil {
			return nil, err
		}
		if exits != "" {
			for _, id := range strings.Split(exits, "\n") {
				o.ExitNodes = append(o.ExitNodes, names[id])
			}
		}
		resp.Offers = append(resp.Offers, o)
	}
	return connect.NewResponse(resp), rows.Err()
}
