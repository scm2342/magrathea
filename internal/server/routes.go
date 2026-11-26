package server

import (
	"context"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// ListRoutes returns the routes and their gateways (plans/24).
func (a *adminService) ListRoutes(ctx context.Context, _ *connect.Request[apiv1.ListRoutesRequest]) (*connect.Response[apiv1.ListRoutesResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListRoutesResponse{}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT id, name, cidrs, routed, site_connections FROM routes
		WHERE network_id = ? ORDER BY name`, n.id)
	if err != nil {
		return nil, err
	}
	byID := map[string]*apiv1.Route{}
	for rows.Next() {
		r := &apiv1.Route{}
		var cidrs string
		if err := rows.Scan(&r.Id, &r.Name, &cidrs, &r.Routed, &r.SiteConnections); err != nil {
			rows.Close()
			return nil, err
		}
		r.Cidrs = strings.Split(cidrs, "\n")
		byID[r.Id] = r
		resp.Routes = append(resp.Routes, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The gateways: devices, and server nodes (plan 27).
	rows, err = s.cfg.State.QueryContext(ctx, `SELECT g.route_id, g.device_id, '', d.name, coalesce(u.login, ''), g.weight, d.state
		FROM route_gateways g JOIN devices d ON d.id = g.device_id LEFT JOIN users u ON u.id = d.owner_user_id
		UNION ALL SELECT g.route_id, '', g.node_id, n.name, '', g.weight, n.state
		FROM route_node_gateways g JOIN nodes n ON n.id = g.node_id
		ORDER BY 1, 4`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var route string
		g := &apiv1.RouteGatewayInfo{}
		if err := rows.Scan(&route, &g.DeviceId, &g.NodeId, &g.DeviceName, &g.Owner, &g.Weight, &g.State); err != nil {
			return nil, err
		}
		g.ServerNode = g.GetNodeId() != ""
		if r := byID[route]; r != nil {
			r.Gateways = append(r.Gateways, g)
		}
	}
	return connect.NewResponse(resp), rows.Err()
}
