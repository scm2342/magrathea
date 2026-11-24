package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// ExplainReachability answers "can A reach B with this protocol and port?" (plans/22): it compiles the current
// policy with the current state, as the configurations of the hosts, and gives the rules and the policy lines.
func (a *adminService) ExplainReachability(ctx context.Context, req *connect.Request[apiv1.ExplainReachabilityRequest]) (*connect.Response[apiv1.ExplainReachabilityResponse], error) {
	s := a.s
	if _, err := s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	m := req.Msg
	proto := strings.ToLower(m.GetProto())
	switch {
	case proto != policy.ProtoTCP && proto != policy.ProtoUDP && proto != policy.ProtoICMP:
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("proto %q: tcp, udp or icmp", m.GetProto()))
	case proto != policy.ProtoICMP && (m.GetPort() < 1 || m.GetPort() > 65535):
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("port %d: 1 to 65535", m.GetPort()))
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	from, err := s.hostByName(ctx, n.id, m.GetFrom())
	if err != nil {
		return nil, err
	}
	to, err := s.hostByName(ctx, n.id, m.GetTo())
	if err != nil {
		return nil, err
	}
	model, err := statemodel.Model(ctx, s.cfg.State, n.id, n.zone, s.cfg.APIPort)
	if err != nil {
		return nil, err
	}
	text, err := statemodel.Policy(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	var revision uint64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT revision FROM policies WHERE network_id = ?`, n.id).Scan(&revision); err != nil {
		return nil, err
	}
	pol, err := policy.Parse(text)
	if err != nil {
		return nil, err
	}
	out, err := policy.Compile(pol, model)
	if err != nil {
		return nil, err
	}
	e := policy.Explain(pol, model, out, from, to, proto, int(m.GetPort()))
	resp := &apiv1.ExplainReachabilityResponse{Allowed: e.Allowed, Reason: e.Reason, Revision: revision}
	for _, r := range e.Inbound {
		resp.InboundRules = append(resp.InboundRules, r.String())
	}
	for _, r := range e.Outbound {
		resp.OutboundRules = append(resp.OutboundRules, r.String())
	}
	lines := strings.Split(text, "\n")
	for _, l := range e.Lines {
		pl := &apiv1.PolicyLine{Line: uint32(l)}
		if l >= 1 && l <= len(lines) {
			pl.Text = strings.TrimSpace(lines[l-1])
		}
		resp.PolicyLines = append(resp.PolicyLines, pl)
	}
	return connect.NewResponse(resp), nil
}

// hostByName returns the ID of the device (not revoked) or of the active server node with the name.
func (s *Server) hostByName(ctx context.Context, networkID, name string) (string, error) {
	var id string
	err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM devices WHERE network_id = ? AND name = ? AND state <> 'revoked'
		UNION ALL SELECT id FROM nodes WHERE network_id = ? AND name = ? AND state = 'active' LIMIT 1`,
		networkID, name, networkID, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", connect.NewError(connect.CodeNotFound, fmt.Errorf("no device or server node %q", name))
	}
	return id, err
}
