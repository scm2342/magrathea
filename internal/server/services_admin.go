package server

// The view of the services of devices for the frontends (plan 61 §9): the gate, the services with their identities,
// and the offers. Only a read role.

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// ListDeviceServices returns the gate, the services and the offers (plan 61).
func (a *adminService) ListDeviceServices(ctx context.Context,
	req *connect.Request[apiv1.ListDeviceServicesRequest]) (*connect.Response[apiv1.ListDeviceServicesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	resp, err := s.deviceServicesView(ctx, req.Msg.GetRemoved())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// deviceServicesView is the view of ListDeviceServices.
func (s *Server) deviceServicesView(ctx context.Context, removed bool) (*apiv1.ListDeviceServicesResponse, error) {
	q := s.cfg.State
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListDeviceServicesResponse{}
	var cidr4, cidr6 string
	if err := q.QueryRowContext(ctx, `SELECT device_services, cidr4, cidr6 FROM networks WHERE id = ?`, n.id).
		Scan(&resp.Mode, &cidr4, &cidr6); err != nil {
		return nil, err
	}
	// The model: an identity that is a host of the policy runs.
	model, err := statemodel.Model(ctx, q, n.id, n.zone, s.cfg.APIPort)
	if err != nil {
		return nil, err
	}
	runs := map[string]bool{}
	for _, h := range model.Hosts {
		if h.Service != "" {
			runs[h.ID] = true
		}
	}
	snap, err := s.config(ctx) // plan 74 step f: the effective identity of the caller
	if err != nil {
		return nil, err
	}

	filter := " AND state <> 'removed'"
	if removed {
		filter = ""
	}
	// Plan 64 §7: the identity of the caller; for a service of a device, the option of its offer, or own.
	rows, err := q.QueryContext(ctx, `SELECT id, name, source, ports, state, created_ms, end_ms, own, lifetime_ms,
			coalesce((SELECT `+qServiceIdentityPermitted+` FROM service_identities i
				WHERE i.service_id = s.id ORDER BY i.removed_ms IS NULL DESC LIMIT 1), s.identity = 1),
			coalesce((SELECT `+statemodel.ServiceIdentityStrictSQL+` FROM service_identities i
				WHERE i.service_id = s.id ORDER BY i.removed_ms IS NULL DESC LIMIT 1), s.identity_strict = 1)
		FROM services s WHERE network_id = ?`+filter+` ORDER BY name, id`, n.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		sv := &apiv1.DeviceServiceInfo{}
		var ports string
		if err := rows.Scan(&sv.Id, &sv.Name, &sv.Source, &ports, &sv.State, &sv.CreatedMs, &sv.EndMs, &sv.Own,
			&sv.LifetimeMs, &sv.Identity, &sv.IdentityStrict); err != nil {
			rows.Close()
			return nil, err
		}
		for p := range strings.SplitSeq(ports, "\n") {
			if v, err := strconv.ParseUint(p, 10, 16); err == nil {
				sv.Ports = append(sv.Ports, uint32(v))
			}
		}
		resp.Services = append(resp.Services, sv)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, sv := range resp.Services {
		grows, err := q.QueryContext(ctx, `SELECT g.id, g.name FROM service_groups sg JOIN groups g ON g.id = sg.group_id
			WHERE sg.service_id = ? ORDER BY g.id`, sv.Id)
		if err != nil {
			return nil, err
		}
		for grows.Next() {
			var id, name string
			if err := grows.Scan(&id, &name); err != nil {
				grows.Close()
				return nil, err
			}
			sv.GroupIds, sv.Groups = append(sv.GroupIds, id), append(sv.Groups, name)
		}
		grows.Close()
		if err := grows.Err(); err != nil {
			return nil, err
		}
		slices.Sort(sv.Groups)
		if sv.ZoneNames, err = column(ctx, q, `SELECT name FROM service_names WHERE service_id = ? ORDER BY name`,
			sv.Id); err != nil {
			return nil, err
		}
		// S-442: the new names of a waiting service are in its request until the approval (not reserved).
		var pending string
		if err := q.QueryRowContext(ctx, `SELECT pending_names FROM services WHERE id = ?`, sv.Id).Scan(&pending); err != nil {
			return nil, err
		}
		if pending != "" {
			sv.ZoneNames = append(sv.ZoneNames, strings.Split(pending, "\n")...)
			slices.Sort(sv.ZoneNames)
		}
		irows, err := q.QueryContext(ctx, `SELECT i.id, i.device_id, d.name, i.name, i.host_number,
				i.nebula_pubkey IS NOT NULL, i.signing_pubkey IS NOT NULL, d.state, coalesce((SELECT features FROM device_postures p
					WHERE p.device_id = i.device_id), '')
			FROM service_identities i JOIN devices d ON d.id = i.device_id
			WHERE i.service_id = ? AND i.removed_ms IS NULL ORDER BY d.name`, sv.Id)
		if err != nil {
			return nil, err
		}
		for irows.Next() {
			id := &apiv1.ServiceIdentityInfo{}
			var host uint32
			var features string
			if err := irows.Scan(&id.Id, &id.HostId, &id.HostName, &id.Name, &host, &id.Key, &id.SigningKey,
				&id.HostState, &features); err != nil {
				irows.Close()
				return nil, err
			}
			id.Name += "." + n.zone
			if ip4, ip6, err := statemodel.LeaseAddrs(cidr4, cidr6, host); err == nil {
				id.Ip4 = ip4.String()
				if ip6.IsValid() {
					id.Ip6 = ip6.String()
				}
			}
			id.Runs = runs[id.Id]
			id.IdentityState, id.IdentityWaits = identityOf(snap.serviceIdentity, id.Id)
			if st, ok := snap.serviceIdentity[id.Id]; ok { // plan 77 §4.3: the mode, its reason, the end of the warm-up
				id.IdentityMode, id.IdentityModeReason, id.IdentityCertFromMs = st.mode, st.modeReason, st.certFrom
			}
			id.Capable = slices.Contains(strings.Split(features, "\n"), devfeature.ServiceProxy)
			sv.Identities = append(sv.Identities, id)
		}
		irows.Close()
		if err := irows.Err(); err != nil {
			return nil, err
		}
		for _, id := range sv.Identities { // S-430: the state of the proxy that the host reported
			h, err := loadHostRuns(ctx, q, id.HostId)
			if err != nil {
				return nil, err
			}
			if r, st, reason := h.state(runKindService, id.Id, s.cfg.Now()); r != nil {
				id.ProxyState, id.ProxyReason, id.ProxyReportedMs = st, reason, h.reportedMs
			}
		}
	}

	orows, err := q.QueryContext(ctx, `SELECT o.target_kind, o.target_id, coalesce(p.name, g.name, ''), o.own, o.max,
			o.lifetime_ms, o.approval, o.zone_names, o.identity, o.identity_strict
		FROM service_offers o LEFT JOIN profiles p ON o.target_kind = 'profile' AND p.id = o.target_id
			LEFT JOIN groups g ON o.target_kind = 'group' AND g.id = o.target_id
		WHERE o.network_id = ? ORDER BY o.target_kind, 3`, n.id)
	if err != nil {
		return nil, err
	}
	for orows.Next() {
		o := &apiv1.ServiceOfferInfo{}
		var zone string
		if err := orows.Scan(&o.TargetKind, &o.TargetId, &o.TargetName, &o.Own, &o.Max, &o.LifetimeMs, &o.Approval,
			&zone, &o.Identity, &o.IdentityStrict); err != nil {
			orows.Close()
			return nil, err
		}
		if zone != "" {
			o.ZoneNames = strings.Split(zone, "\n")
		}
		resp.Offers = append(resp.Offers, o)
	}
	orows.Close()
	if err := orows.Err(); err != nil {
		return nil, err
	}
	for _, o := range resp.Offers {
		if o.Groups, err = column(ctx, q, `SELECT g.name FROM service_offer_groups og JOIN groups g ON g.id = og.group_id
			WHERE og.network_id = ? AND og.target_kind = ? AND og.target_id = ? ORDER BY g.name`, n.id, o.TargetKind,
			o.TargetId); err != nil {
			return nil, err
		}
	}
	return resp, nil
}
