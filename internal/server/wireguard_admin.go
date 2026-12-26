package server

// The views of the WireGuard bridges for the frontends (plan 58 §4, §6): the bridges, the offers and the peers, and
// the values of the configuration file of a peer. A user without a read role sees the own peers and the bridges of
// the own offers.

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// The values of the configuration of a peer (plan 58 §4).
const (
	peerMTU       = 1280
	peerKeepalive = 25
)

// wireGuardCaller returns the user of the session and whether it has a read role.
func (s *Server) wireGuardCaller(ctx context.Context) (string, bool, error) {
	sess, err := requireSession(ctx, false, s.cfg.Now())
	if err != nil {
		return "", false, err
	}
	roles, err := column(ctx, s.cfg.State, `SELECT role FROM acting_roles WHERE user_id = ?`, sess.GetUserId())
	if err != nil {
		return "", false, err
	}
	return sess.GetUserId(), slices.ContainsFunc(roles, func(r string) bool { return slices.Contains(readRoles, r) }), nil
}

// ListWireGuard returns the ranges, the gate, the bridges, the offers and the peers (plan 58).
func (a *adminService) ListWireGuard(ctx context.Context, _ *connect.Request[apiv1.ListWireGuardRequest]) (*connect.Response[apiv1.ListWireGuardResponse], error) {
	user, full, err := a.s.wireGuardCaller(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.s.wireGuardView(ctx, user, full)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// wireGuardView is the view of ListWireGuard for a user (full: a read role).
func (s *Server) wireGuardView(ctx context.Context, user string, full bool) (*apiv1.ListWireGuardResponse, error) {
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListWireGuardResponse{}
	var perUser int64
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT wireguard_cidr4, wireguard_cidr6, wireguard_max_lifetime_ms,
			wireguard_peers_per_user FROM networks WHERE id = ?`, n.id).Scan(&resp.Range4, &resp.Range6,
		&resp.MaxLifetimeMs, &perUser); err != nil {
		return nil, err
	}
	resp.PeersPerUser = uint32(perUser)
	// The model: an active peer that is not in it is stopped (its owner is disabled, no offer has the bridge, the
	// host of the bridge is not active).
	model := &policy.Model{}
	if err := statemodel.WireGuard(ctx, s.cfg.State, n.id, model); err != nil {
		return nil, err
	}
	inModel := map[string]bool{}
	for _, p := range model.Peers {
		inModel[p.ID] = true
	}
	offered, err := s.userWireGuardOffers(ctx, n.id, user)
	if err != nil {
		return nil, err
	}
	r4, r6, err := statemodel.WireGuardRanges(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}

	// The peers first: a user sees the bridges of the own peers.
	filter, args := "", []any{n.id}
	if !full {
		filter, args = " AND p.owner_user_id = ?", append(args, user)
	}
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT p.id, p.name, p.bridge_id, coalesce(u.login, ''),
			coalesce(r.name, ''), p.state, p.created_ms, p.confirmed_ms, p.end_ms, coalesce(p.ended_ms, 0), p.seen_ms,
			p.host, p.public_key, p.key_by_frontend, p.groups, b.key_changed_ms, b.pool
		FROM wireguard_peers p JOIN wireguard_bridges b ON b.id = p.bridge_id
			LEFT JOIN users u ON u.id = p.owner_user_id LEFT JOIN profiles r ON r.id = p.owner_profile_id
		WHERE p.network_id = ?`+filter+` ORDER BY p.state = 'ended', p.name`, args...)
	if err != nil {
		return nil, err
	}
	type peerRow struct {
		info      *apiv1.WireGuardPeerInfo
		bridge    string
		host      int
		changedMs int64
		pool      int
	}
	var peers []peerRow
	for rows.Next() {
		p := &apiv1.WireGuardPeerInfo{}
		var r peerRow
		if err := rows.Scan(&p.Id, &p.Name, &r.bridge, &p.OwnerLogin, &p.OwnerProfile, &p.State, &p.CreatedMs,
			&p.ConfirmedMs, &p.EndMs, &p.EndedMs, &p.SeenMs, &r.host, &p.PublicKey, &p.KeyByFrontend, &p.Groups,
			&r.changedMs, &r.pool); err != nil {
			rows.Close()
			return nil, err
		}
		r.info = p
		peers = append(peers, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := s.cfg.Now().UnixMilli()
	access, err := statemodel.PeerAccessEnds(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	bridgeIDs := map[string]bool{}
	for _, r := range peers {
		p := r.info
		bridgeIDs[r.bridge] = true
		if r4.IsValid() {
			if p4, p6, err := statemodel.WireGuardPools(r4, r6, r.pool); err == nil {
				ip4, ip6 := statemodel.WireGuardPeerAddrs(p4, p6, r.host)
				p.Ip4, p.Ip6 = ip4.String(), ip6.String()
			}
		}
		if p.IdleAtMs, err = statemodel.PeerIdleAt(ctx, s.cfg.State, p.Id); err != nil {
			return nil, err
		}
		if a, ok := access[p.Id]; ok && a.AccessEndMs < p.EndMs { // plan 68 §4.7
			p.AccessEndMs = a.AccessEndMs
		}
		switch {
		case p.State == "active" && p.EndMs <= now:
			p.State = "ended"
		case p.State == "active" && !inModel[p.Id]:
			p.State = "stopped"
		case p.State == "active" && p.AccessEndMs > 0 && now >= p.AccessEndMs:
			p.State = "access-ended"
		case p.State == "active" && p.IdleAtMs > 0 && now >= p.IdleAtMs:
			p.State = "idle"
		}
		// A new key of the bridge (not its first key) after the creation or the last confirmation of the peer: the
		// owner gets the configuration again (a renewal shows it).
		p.Outdated = p.State != "ended" && r.changedMs > max(p.CreatedMs, p.ConfirmedMs)
		resp.Peers = append(resp.Peers, p)
	}

	// The bridges: all for a read role; else the offered ones and those of the own peers.
	brows, err := s.cfg.State.QueryContext(ctx, `SELECT b.id, b.name, coalesce(b.device_id, b.node_id),
			coalesce(d.name, nd.name, ''), b.node_id IS NOT NULL, b.endpoint, b.pool, b.public_key, b.keys_ms,
			b.dns_forward, coalesce(d.state, nd.state, ''), b.rekey_ms,
			(SELECT count(*) FROM wireguard_peers p WHERE p.bridge_id = b.id AND p.state = 'active' AND p.end_ms > ?)
		FROM wireguard_bridges b LEFT JOIN devices d ON d.id = b.device_id LEFT JOIN nodes nd ON nd.id = b.node_id
		WHERE b.network_id = ? AND b.deleted_ms IS NULL ORDER BY b.name`, now, n.id)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for brows.Next() {
		b := &apiv1.WireGuardBridgeInfo{}
		var pool int
		if err := brows.Scan(&b.Id, &b.Name, &b.HostId, &b.HostName, &b.ServerNode, &b.Endpoint, &pool, &b.PublicKey,
			&b.KeysMs, &b.DnsForward, &b.HostState, &b.RekeyMs, &b.Peers); err != nil {
			brows.Close()
			return nil, err
		}
		names[b.Id] = b.Name
		if r4.IsValid() {
			if p4, p6, err := statemodel.WireGuardPools(r4, r6, pool); err == nil {
				b.Pool4, b.Pool6 = p4.String(), p6.String()
			}
		}
		if !full && !bridgeIDs[b.Id] && offered[b.Id] == nil {
			continue
		}
		resp.Bridges = append(resp.Bridges, b)
	}
	brows.Close()
	if err := brows.Err(); err != nil {
		return nil, err
	}
	for _, b := range resp.Bridges {
		if b.Hosted, err = hostsBridges(ctx, s.cfg.State, nullString(b.HostId, !b.ServerNode),
			nullString(b.HostId, b.ServerNode)); err != nil {
			return nil, err
		}
		if b.ServerNode {
			continue // S-430: a bridge on a server node has its state in the metrics of that node
		}
		h, err := loadHostRuns(ctx, s.cfg.State, b.HostId)
		if err != nil {
			return nil, err
		}
		if r, st, reason := h.state(runKindBridge, b.Id, s.cfg.Now()); r != nil {
			b.RunState, b.RunReason, b.RunReportedMs, b.LastContactMs = st, reason, h.reportedMs, r.GetContactMs()
		}
	}
	for _, p := range peers {
		p.info.Bridge = names[p.bridge]
	}
	for id, o := range offered {
		if names[id] != "" {
			resp.Offered = append(resp.Offered, &apiv1.WireGuardOffered{Bridge: names[id], Groups: o.groups,
				Approval: o.approval})
		}
	}
	slices.SortFunc(resp.Offered, func(a, b *apiv1.WireGuardOffered) int { return strings.Compare(a.Bridge, b.Bridge) })
	if !full {
		return resp, nil
	}
	orows, err := s.cfg.State.QueryContext(ctx, `SELECT o.target_kind, o.target_id, coalesce(p.name, g.name, ''),
			o.bridge_ids, o.groups, o.approval
		FROM wireguard_offers o LEFT JOIN profiles p ON o.target_kind = 'profile' AND p.id = o.target_id
			LEFT JOIN groups g ON o.target_kind = 'group' AND g.id = o.target_id
		WHERE o.network_id = ? ORDER BY o.target_kind, 3`, n.id)
	if err != nil {
		return nil, err
	}
	defer orows.Close()
	for orows.Next() {
		o := &apiv1.WireGuardOfferInfo{}
		var ids string
		if err := orows.Scan(&o.TargetKind, &o.TargetId, &o.TargetName, &ids, &o.Groups, &o.Approval); err != nil {
			return nil, err
		}
		for _, id := range strings.Split(ids, "\n") {
			if names[id] != "" {
				o.Bridges = append(o.Bridges, names[id])
			}
		}
		resp.Offers = append(resp.Offers, o)
	}
	return resp, orows.Err()
}

func nullString(s string, valid bool) sql.NullString { return sql.NullString{String: s, Valid: valid} }

// wireGuardOffer is the union of the offers of a user for one bridge.
type wireGuardOffer struct{ groups, approval string }

// userWireGuardOffers returns the bridges that the offers of the groups of a user give (inherit and approval none win,
// as in the state machine).
func (s *Server) userWireGuardOffers(ctx context.Context, networkID, user string) (map[string]*wireGuardOffer, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT o.bridge_ids, o.groups, o.approval FROM wireguard_offers o
		JOIN user_groups ug ON ug.group_id = o.target_id JOIN groups g ON g.id = o.target_id AND g.deleted_ms IS NULL
		WHERE o.network_id = ? AND o.target_kind = 'group' AND ug.user_id = ?`, networkID, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*wireGuardOffer{}
	for rows.Next() {
		var ids, g, a string
		if err := rows.Scan(&ids, &g, &a); err != nil {
			return nil, err
		}
		for _, id := range strings.Split(ids, "\n") {
			o := out[id]
			if o == nil {
				o = &wireGuardOffer{groups: "none", approval: "admin"}
				out[id] = o
			}
			if g == "inherit" {
				o.groups = "inherit"
			}
			if a == "none" {
				o.approval = "none"
			}
		}
	}
	return out, rows.Err()
}

// GetWireGuardPeerConfig returns the values of the configuration file of a peer (plan 58 §4): to its owner or to a
// reader. AllowedIPs: the DNS addresses of the pools, the overlay networks and the routes that the policy gives to
// the peer (the outbound rules of the bridge identity with the address of the peer or the pool), never 0.0.0.0/0.
func (a *adminService) GetWireGuardPeerConfig(ctx context.Context, req *connect.Request[apiv1.GetWireGuardPeerConfigRequest]) (*connect.Response[apiv1.GetWireGuardPeerConfigResponse], error) {
	user, full, err := a.s.wireGuardCaller(ctx)
	if err != nil {
		return nil, err
	}
	out, err := a.s.peerConfig(ctx, user, full, req.Msg.GetPeerId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(out), nil
}

// peerConfig returns the values of the configuration of a peer for a user (full: a read role; else only the owner).
func (s *Server) peerConfig(ctx context.Context, user string, full bool, peerID string) (*apiv1.GetWireGuardPeerConfigResponse, error) {
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var name, bridge, owner, endpoint, pub, state string
	var host, pool int
	err = s.cfg.State.QueryRowContext(ctx, `SELECT p.name, p.bridge_id, coalesce(p.owner_user_id, ''), p.host,
			p.state, b.endpoint, b.public_key, b.pool
		FROM wireguard_peers p JOIN wireguard_bridges b ON b.id = p.bridge_id
		WHERE p.id = ? AND p.network_id = ? AND b.deleted_ms IS NULL`, peerID, n.id).Scan(&name, &bridge,
		&owner, &host, &state, &endpoint, &pub, &pool)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !full && owner != user) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no such WireGuard peer"))
	} else if err != nil {
		return nil, err
	}
	switch {
	case state == "ended":
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the peer ended"))
	case pub == "":
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the bridge has no key yet: its "+
			"host did not record it (the host must report the capability wireguard-bridge)"))
	}
	r4, r6, err := statemodel.WireGuardRanges(ctx, s.cfg.State, n.id)
	if err != nil {
		return nil, err
	}
	p4, p6, err := statemodel.WireGuardPools(r4, r6, pool)
	if err != nil {
		return nil, err
	}
	ip4, ip6 := statemodel.WireGuardPeerAddrs(p4, p6, host)
	dns4, dns6 := statemodel.WireGuardPeerAddrs(p4, p6, 1)
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return nil, err
	}
	out := &apiv1.GetWireGuardPeerConfigResponse{PeerName: name, Address4: netip.PrefixFrom(ip4, 32).String(),
		Address6: netip.PrefixFrom(ip6, 128).String(), Dns4: dns4.String(), Dns6: dns6.String(), Zone: n.zone,
		Mtu: peerMTU, BridgePublicKey: pub, Endpoint: endpoint, KeepaliveS: peerKeepalive}
	allowed := []netip.Prefix{netip.PrefixFrom(dns4, 32), netip.PrefixFrom(dns6, 128), n.cidr4, n.cidr6}
	routes, err := s.peerRoutes(ctx, bridge, []netip.Prefix{netip.PrefixFrom(ip4, 32), netip.PrefixFrom(ip6, 128),
		p4, p6})
	if err != nil {
		return nil, err
	}
	for _, r := range append(allowed, routes...) {
		if r.IsValid() && r.Bits() > 0 && !slices.Contains(out.AllowedIps, r.String()) {
			out.AllowedIps = append(out.AllowedIps, r.String())
		}
	}
	return out, nil
}

// peerRoutes returns the networks of the routes that the bridge identity sends to for a peer: the outbound rules of
// its configuration with a cidr and a local_cidr of the peer (its addresses or the pools).
func (s *Server) peerRoutes(ctx context.Context, bridge string, local []netip.Prefix) ([]netip.Prefix, error) {
	snap, err := s.config(ctx)
	if err != nil {
		return nil, err
	}
	var yml []byte
	for _, b := range snap.bundles {
		for _, br := range b.GetWireguardBridges() {
			if br.GetBridgeId() == bridge {
				yml = br.GetNebulaConfig()
			}
		}
	}
	if yml == nil {
		return nil, nil // the bridge is not in the configuration (its host is not active)
	}
	cfg, err := nebulacfg.Parse(yml)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, r := range cfg.Firewall.Outbound {
		lc, err1 := netip.ParsePrefix(r.LocalCIDR)
		dst, err2 := netip.ParsePrefix(r.CIDR)
		if err1 != nil || err2 != nil || !slices.Contains(local, lc) {
			continue
		}
		out = append(out, dst.Masked())
	}
	return out, nil
}
