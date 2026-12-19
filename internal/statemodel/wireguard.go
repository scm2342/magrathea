package statemodel

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
)

// FeatureFirewallCIDR is the device feature of plan 58 §3: the agent accepts firewall rules with cidr and unsafe
// routes with an MTU. Only a host whose agent reports it gets the rules and the routes of WireGuard peers.
const FeatureFirewallCIDR = "device/firewall-cidr"

// The sizes of the pools of a bridge: an IPv4 /24 and an IPv6 /64 (plan 58 §2).
const (
	WireGuardPool4 = 24
	WireGuardPool6 = 64
)

// WireGuardPools returns the pools with the number i in the WireGuard ranges r4 and r6: the i-th /24 and the i-th /64.
func WireGuardPools(r4, r6 netip.Prefix, i int) (netip.Prefix, netip.Prefix, error) {
	if i < 0 || i >= 1<<(WireGuardPool4-r4.Bits()) || i >= 1<<(WireGuardPool6-r6.Bits()) {
		return netip.Prefix{}, netip.Prefix{}, fmt.Errorf("pool %d outside %s and %s", i, r4, r6)
	}
	b4 := r4.Addr().As4()
	binary.BigEndian.PutUint32(b4[:], binary.BigEndian.Uint32(b4[:])+uint32(i)<<(32-WireGuardPool4))
	b6 := r6.Addr().As16()
	binary.BigEndian.PutUint64(b6[:8], binary.BigEndian.Uint64(b6[:8])+uint64(i))
	return netip.PrefixFrom(netip.AddrFrom4(b4), WireGuardPool4), netip.PrefixFrom(netip.AddrFrom16(b6), WireGuardPool6),
		nil
}

// WireGuardPeerAddrs returns the addresses of host number n (2 to 254; 1 is the DNS of the bridge) in the pools.
func WireGuardPeerAddrs(p4, p6 netip.Prefix, n int) (netip.Addr, netip.Addr) {
	b4 := p4.Addr().As4()
	b4[3] = byte(n)
	b6 := p6.Addr().As16()
	binary.BigEndian.PutUint64(b6[8:], uint64(n))
	return netip.AddrFrom4(b4), netip.AddrFrom16(b6)
}

// WireGuardRanges returns the WireGuard ranges of the network; both invalid when it has none.
func WireGuardRanges(ctx context.Context, q Querier, networkID string) (netip.Prefix, netip.Prefix, error) {
	var c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT wireguard_cidr4, wireguard_cidr6 FROM networks WHERE id = ?`,
		networkID).Scan(&c4, &c6); err != nil || c4 == "" {
		return netip.Prefix{}, netip.Prefix{}, err
	}
	r4, err := netip.ParsePrefix(c4)
	if err != nil {
		return netip.Prefix{}, netip.Prefix{}, err
	}
	r6, err := netip.ParsePrefix(c6)
	return r4, r6, err
}

// bridgeHostRule is the rule for the device d that is the host of a bridge, at each compilation (S-413): a service
// device, or the device of a user with an acting role owner or admin (root on the host reads the traffic of the peers).
const bridgeHostRule = `(d.owner_profile_id IS NOT NULL OR EXISTS (SELECT 1 FROM acting_roles r
	WHERE r.user_id = d.owner_user_id AND r.role IN ('owner', 'admin')))`

// BridgeCertName is the name of the certificate of a bridge identity: the ID of the bridge (not a DNS name, so that no
// device or node has it).
func BridgeCertName(bridgeID string) string { return bridgeID }

// WireGuard adds the bridges, their identities and the active peers to the model (plan 58, ADR-0090). A bridge whose
// host is not active (a device that is not active, a node that is not active, a node without the gate of the routing
// on server nodes) is not in the model; its peers neither. A peer is in the model when it is active, its owner is not
// disabled, the gate is on, and the peer of a user (by_offer) still has an offer for its bridge. The model has no
// time: the bridge removes a peer at its end itself, and the FSM ends it with the next change.
func WireGuard(ctx context.Context, q Querier, networkID string, model *policy.Model) error {
	r4, r6, err := WireGuardRanges(ctx, q, networkID)
	if err != nil || !r4.IsValid() {
		return err
	}
	var cidr4, cidr6 string
	var gate int64
	var nodeRouting bool
	if err := q.QueryRowContext(ctx, `SELECT cidr4, cidr6, wireguard_max_lifetime_ms, node_routing FROM networks
		WHERE id = ?`, networkID).Scan(&cidr4, &cidr6, &gate, &nodeRouting); err != nil {
		return err
	}
	rows, err := q.QueryContext(ctx, `SELECT b.id, b.name, b.pool, b.host_number FROM wireguard_bridges b
		LEFT JOIN devices d ON d.id = b.device_id LEFT JOIN nodes n ON n.id = b.node_id
		WHERE b.network_id = ? AND b.deleted_ms IS NULL AND ((d.state = 'active' AND `+bridgeHostRule+`)
			OR (n.state = 'active' AND ?))
		ORDER BY b.name`, networkID, nodeRouting)
	if err != nil {
		return err
	}
	type bridge struct {
		id, name   string
		pool, host int
	}
	var bridges []bridge
	for rows.Next() {
		var b bridge
		if err := rows.Scan(&b.id, &b.name, &b.pool, &b.host); err != nil {
			rows.Close()
			return err
		}
		bridges = append(bridges, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	byID := map[string]policy.Bridge{}
	for _, b := range bridges {
		p4, p6, err := WireGuardPools(r4, r6, b.pool)
		if err != nil {
			return err
		}
		ip4, ip6, err := LeaseAddrs(cidr4, cidr6, uint32(b.host))
		if err != nil {
			return err
		}
		model.Hosts = append(model.Hosts, policy.Host{ID: b.id, Bridge: b.name, CertName: BridgeCertName(b.id),
			Groups: []string{policy.GroupWireGuardBridge}, Operational: true, IP4: ip4, IP6: ip6,
			UnsafeNetworks: []netip.Prefix{p4, p6}, FirewallCIDR: true})
		pb := policy.Bridge{Name: b.name, HostID: b.id, Pool4: p4, Pool6: p6}
		model.Bridges = append(model.Bridges, pb)
		byID[b.id] = pb
	}
	if gate == 0 || len(bridges) == 0 {
		return nil
	}
	prows, err := q.QueryContext(ctx, `SELECT p.id, p.name, p.bridge_id, coalesce(p.owner_user_id, ''),
			coalesce(p.owner_profile_id, ''), coalesce(u.login, ''), p.groups, p.by_offer, p.host
		FROM wireguard_peers p LEFT JOIN users u ON u.id = p.owner_user_id
		WHERE p.network_id = ? AND p.state = 'active' AND (u.id IS NULL OR u.state <> 'disabled')
			AND p.consent_restricted_ms IS NULL
		ORDER BY p.id`, networkID)
	if err != nil {
		return err
	}
	type peer struct {
		id, name, bridge, user, profile, login, groups string
		byOffer                                        bool
		host                                           int
	}
	var peers []peer
	for prows.Next() {
		var p peer
		if err := prows.Scan(&p.id, &p.name, &p.bridge, &p.user, &p.profile, &p.login, &p.groups, &p.byOffer,
			&p.host); err != nil {
			prows.Close()
			return err
		}
		peers = append(peers, p)
	}
	prows.Close()
	if err := prows.Err(); err != nil {
		return err
	}
	// Defense in depth (S-406): one address has one peer, the newest (the IDs grow with the time).
	newest := map[string]string{}
	for _, p := range peers {
		newest[fmt.Sprint(p.bridge, "/", p.host)] = p.id
	}
	for _, p := range peers {
		b, ok := byID[p.bridge]
		if !ok || newest[fmt.Sprint(p.bridge, "/", p.host)] != p.id {
			continue
		}
		// The rights follow the present offers (S-417): of the groups of the owner, or of the profile; a peer that an
		// admin added without an offer has no groups.
		var groups string
		if p.user != "" {
			offered, g, err := userOffer(ctx, q, networkID, p.user, p.bridge)
			if err != nil {
				return err
			}
			if !offered && p.byOffer {
				continue // stopped: no offer of the groups of the owner has the bridge any more
			}
			groups = g
		} else if groups, err = profileOffer(ctx, q, networkID, p.profile, p.bridge); err != nil {
			return err
		}
		pp := policy.Peer{ID: p.id, Name: p.name, Bridge: b.Name, Login: p.login}
		pp.IP4, pp.IP6 = WireGuardPeerAddrs(b.Pool4, b.Pool6, p.host)
		if groups == "inherit" {
			if pp.Groups, err = peerGroups(ctx, q, p.user, p.profile, p.login); err != nil {
				return err
			}
		}
		model.Peers = append(model.Peers, pp)
	}
	return nil
}

// userOffer reports whether an offer of the groups of a user has the bridge, and the groups setting of the union of
// these offers (inherit when one has it).
func userOffer(ctx context.Context, q Querier, networkID, userID, bridgeID string) (bool, string, error) {
	rows, err := q.QueryContext(ctx, `SELECT o.bridge_ids, o.groups FROM wireguard_offers o
		JOIN user_groups ug ON ug.group_id = o.target_id JOIN groups g ON g.id = o.target_id AND g.deleted_ms IS NULL
		WHERE o.network_id = ? AND o.target_kind = 'group' AND ug.user_id = ?`, networkID, userID)
	if err != nil {
		return false, "", err
	}
	defer rows.Close()
	offered, groups := false, "none"
	for rows.Next() {
		var bridges, g string
		if err := rows.Scan(&bridges, &g); err != nil {
			return false, "", err
		}
		if slices.Contains(strings.Split(bridges, "\n"), bridgeID) {
			offered = true
			if g == "inherit" {
				groups = "inherit"
			}
		}
	}
	return offered, groups, rows.Err()
}

// profileOffer returns the groups setting of the offer of a profile for the bridge ("none" without one).
func profileOffer(ctx context.Context, q Querier, networkID, profileID, bridgeID string) (string, error) {
	var bridges, groups string
	err := q.QueryRowContext(ctx, `SELECT bridge_ids, groups FROM wireguard_offers WHERE network_id = ?
		AND target_kind = 'profile' AND target_id = ?`, networkID, profileID).Scan(&bridges, &groups)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !slices.Contains(strings.Split(bridges, "\n"), bridgeID) {
		return "none", nil
	}
	return groups, err
}

// peerGroups are the groups of a peer with the setting inherit: the groups of its owner as a device of the owner
// gets them (of the user and u:<login>, or of the profile), without the system groups.
func peerGroups(ctx context.Context, q Querier, userID, profileID, login string) ([]string, error) {
	profileGroups, err := list(ctx, q, `SELECT g.name FROM profile_groups pg JOIN groups g ON g.id = pg.group_id
		WHERE pg.profile_id = ? AND g.deleted_ms IS NULL`, profileID)
	if err != nil {
		return nil, err
	}
	ownerGroups, err := list(ctx, q, `SELECT g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id
		WHERE ug.user_id = ? AND g.deleted_ms IS NULL`, userID)
	if err != nil {
		return nil, err
	}
	all, err := pki.OperationalGroups(profileGroups, nil, ownerGroups, login)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(g string) bool { return strings.HasPrefix(g, "mg:") }), nil
}

// hostFeatures marks the hosts of the model whose agent (a device: its last posture) or node (the node gate) reports
// the device feature firewall-cidr, and the capability dns-wildcard.
func hostFeatures(ctx context.Context, q Querier, model *policy.Model) error {
	have, wildcard := map[string]bool{}, map[string]bool{}
	for _, query := range []string{`SELECT device_id, features FROM device_postures`,
		`SELECT node_id, features FROM node_versions`} {
		rows, err := q.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var fs sql.NullString
			if err := rows.Scan(&id, &fs); err != nil {
				rows.Close()
				return err
			}
			list := strings.Split(fs.String, "\n")
			have[id] = slices.Contains(list, FeatureFirewallCIDR)
			wildcard[id] = slices.Contains(list, devfeature.DNSWildcard)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for i := range model.Hosts {
		if model.Hosts[i].Bridge == "" {
			model.Hosts[i].FirewallCIDR = have[model.Hosts[i].ID]
			model.Hosts[i].DNSWildcard = wildcard[model.Hosts[i].ID]
		}
	}
	return nil
}

// BridgePrefix is the prefix of the ID of a WireGuard bridge (ids.WireGuardBridge): the subject of the entitlement of
// its identity.
const BridgePrefix = "wgb_"

// bridgeEntitlement is the entitlement of the identity of a WireGuard bridge (plan 58 §9, ADR-0090): the Nebula key
// that the host signed, the name (the bridge ID), only the group mg:wireguard-bridge, the address of the identity, and
// the pools as unsafe networks. nil: the bridge is deleted, has no keys yet, or its host is not active (a server node
// also needs the gate of the routing on server nodes).
func bridgeEntitlement(ctx context.Context, q Querier, bridgeID string) (*raftv1.Entitlement, error) {
	var netID, cidr4, cidr6 string
	var pool, host int
	var key []byte
	var device, node sql.NullString
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6, b.pool, b.host_number, b.nebula_pubkey, b.device_id,
			b.node_id
		FROM wireguard_bridges b JOIN networks n ON n.id = b.network_id
		WHERE b.id = ? AND b.deleted_ms IS NULL AND b.nebula_pubkey IS NOT NULL`, bridgeID).Scan(&netID, &cidr4, &cidr6,
		&pool, &host, &key, &device, &node)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var active bool
	if device.Valid {
		err = q.QueryRowContext(ctx, `SELECT state = 'active' AND `+bridgeHostRule+` FROM devices d WHERE id = ?`,
			device.String).Scan(&active)
	} else {
		err = q.QueryRowContext(ctx, `SELECT n.state = 'active' AND w.node_routing FROM nodes n JOIN networks w
			ON w.id = n.network_id WHERE n.id = ?`, node.String).Scan(&active)
	}
	if err != nil || !active {
		return nil, err
	}
	r4, r6, err := WireGuardRanges(ctx, q, netID)
	if err != nil {
		return nil, err
	}
	p4, p6, err := WireGuardPools(r4, r6, pool)
	if err != nil {
		return nil, err
	}
	a4, a6, err := LeaseAddrs(cidr4, cidr6, uint32(host))
	if err != nil {
		return nil, err
	}
	c4, _ := netip.ParsePrefix(cidr4)
	c6, _ := netip.ParsePrefix(cidr6)
	op, _, err := deviceLifetimes(ctx, q, "")
	if err != nil {
		return nil, err
	}
	return &raftv1.Entitlement{Version: 1, NetworkId: netID, SubjectId: bridgeID, NebulaPubkey: key, Operational: true,
		Name: BridgeCertName(bridgeID), Groups: []string{policy.GroupWireGuardBridge},
		Networks:       []string{netip.PrefixFrom(a4, c4.Bits()).String(), netip.PrefixFrom(a6, c6.Bits()).String()},
		UnsafeNetworks: []string{p4.String(), p6.String()}, MaxLifetimeMs: op.Milliseconds()}, nil
}
