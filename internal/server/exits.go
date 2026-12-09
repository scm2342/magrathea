package server

import (
	"context"
	"slices"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// deviceSettings returns the effective settings of each active device (plans/24, by device ID), its exit node offer
// (from the resolved exit settings: question 106), and the device IDs of the exit nodes.
func deviceSettings(ctx context.Context, q querier, networkID string, model *policy.Model, out *policy.Output) (
	map[string][]*apiv1.Setting, map[string]*apiv1.ExitOffer, map[string]bool, error) {
	exitHosts := map[string]bool{}
	for _, e := range model.Exits {
		exitHosts[e.HostID] = true
	}
	src, err := statemodel.LoadSettings(ctx, q, networkID)
	if err != nil {
		return nil, nil, nil, err
	}
	profiles, err := statemodel.DeviceProfiles(ctx, q, networkID)
	if err != nil {
		return nil, nil, nil, err
	}
	grants, err := statemodel.LoadGrants(ctx, q, networkID) // plan 47 §6.3: a lock applies only when accepted
	if err != nil {
		return nil, nil, nil, err
	}
	hosts := map[string]policy.Host{}
	for _, h := range model.Hosts {
		hosts[h.ID] = h
	}
	all, offers := map[string][]*apiv1.Setting{}, map[string]*apiv1.ExitOffer{}
	for _, h := range model.Hosts {
		if !h.Operational || h.Device == "" {
			continue
		}
		eff, _ := settings.Resolve(src.Entries(h.ID, profiles[h.ID], h.Groups))
		for _, d := range settings.Catalogue {
			if e := eff[d.Key]; !d.AdminOnly && e.Rule == settings.Locked && !grants.LockApplies(h.ID, d.Key, e.Value) {
				e.Rule = settings.Simple // the lock waits for the acceptance of the device
				eff[d.Key] = e
			}
		}
		// Only the settings that differ from the catalogue: the agent knows the defaults, and a network without
		// settings keeps the same bundles.
		for _, d := range settings.Catalogue {
			if e := eff[d.Key]; e.Source != "default" || e.Rule != d.Rule {
				all[h.ID] = append(all[h.ID], &apiv1.Setting{Key: e.Key, Value: e.Value, Rule: e.Rule, Source: e.Source})
			}
		}
		mode := settings.String(eff["exit.mode"].Value)
		if mode == "off" && eff["exit.mode"].Source == "default" {
			continue // no offer
		}
		kill := settings.String(eff["exit.kill_switch"].Value)
		o := &apiv1.ExitOffer{Mode: mode, KillSwitch: kill == "on" || (kill == "default" && mode == "required"),
			BlockLocalNetwork: settings.String(eff["exit.local_network"].Value) == "block"}
		names := settings.Strings(eff["exit.nodes"].Value)
		uses := out.ExitUses[h.ID]
		for _, e := range model.Exits {
			if !slices.Contains(names, e.Name) || !slices.Contains(uses, e.Name) {
				continue
			}
			gw := hosts[e.HostID]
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
	return all, offers, exitHosts, nil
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
	// On a device or on a server node (plan 27).
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT e.id, e.name, coalesce(e.device_id, ''), coalesce(e.node_id, ''),
			coalesce(d.name, nd.name), coalesce(u.login, ''), coalesce(d.state, nd.state)
		FROM exit_nodes e LEFT JOIN devices d ON d.id = e.device_id LEFT JOIN users u ON u.id = d.owner_user_id
			LEFT JOIN nodes nd ON nd.id = e.node_id
		WHERE e.network_id = ? ORDER BY e.name`, n.id)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for rows.Next() {
		e := &apiv1.ExitNode{}
		if err := rows.Scan(&e.Id, &e.Name, &e.DeviceId, &e.NodeId, &e.DeviceName, &e.Owner, &e.State); err != nil {
			rows.Close()
			return nil, err
		}
		e.ServerNode = e.GetNodeId() != ""
		names[e.GetId()] = e.GetName()
		resp.ExitNodes = append(resp.ExitNodes, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.cfg.State.QueryContext(ctx, `SELECT o.target_kind, o.target_id, coalesce(p.name, g.name, ''), o.mode,
			o.exit_node_ids, o.kill_switch, o.block_local_network, o.priority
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
		if err := rows.Scan(&o.TargetKind, &o.TargetId, &o.TargetName, &o.Mode, &exits, &o.KillSwitch, &o.BlockLocalNetwork,
			&o.Priority); err != nil {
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
