package statemodel

// The entitlements of ADR-0052 (release 0.18): what the signer of a node may issue for a device. The state machine
// and the server compute the same content from the state; the voters sign it.

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"google.golang.org/protobuf/proto"
)

// EntitlementLimit is the longest validity of a signature on an entitlement (ADR-0052), also when
// max_replica_staleness is off.
const EntitlementLimit = 30 * 24 * time.Hour

// Entitlement returns the content of the entitlement of the device or the server node: without the voter, the time
// and the end. nil: the subject gets no certificate (suspended, revoked, removed, unknown, a node without its key).
func Entitlement(ctx context.Context, q Querier, deviceID string) (*raftv1.Entitlement, error) {
	switch {
	case strings.HasPrefix(deviceID, "nod_"):
		return nodeEntitlement(ctx, q, deviceID)
	case strings.HasPrefix(deviceID, "tok_"):
		return tokenEntitlement(ctx, q, deviceID)
	case strings.HasPrefix(deviceID, LeasePrefix):
		return leaseEntitlement(ctx, q, strings.TrimPrefix(deviceID, LeasePrefix))
	}
	var netID, cidr4, cidr6, zone, name, state, ip4, ip6 string
	var user, profile, login sql.NullString
	var pub []byte
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6, n.dns_zone, d.name, d.state, d.ip4, d.ip6,
			d.owner_user_id, d.owner_profile_id, u.login, d.nebula_pubkey
		FROM devices d JOIN networks n ON n.id = d.network_id LEFT JOIN users u ON u.id = d.owner_user_id
		WHERE d.id = ?`, deviceID).Scan(&netID, &cidr4, &cidr6, &zone, &name, &state, &ip4, &ip6, &user, &profile,
		&login, &pub)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e := &raftv1.Entitlement{Version: 1, NetworkId: netID, SubjectId: deviceID, NebulaPubkey: pub}
	switch state {
	case "active":
		e.Operational = true
	case "pending", "quarantined", "lapsed":
	default:
		return nil, nil
	}
	for _, p := range [][2]string{{ip4, cidr4}, {ip6, cidr6}} {
		a, err := netip.ParseAddr(p[0])
		if err != nil {
			return nil, err
		}
		c, err := netip.ParsePrefix(p[1])
		if err != nil {
			return nil, err
		}
		e.Networks = append(e.Networks, netip.PrefixFrom(a, c.Bits()).String())
	}
	if !e.Operational {
		return e, nil // the bootstrap certificate: the device ID, only mg:bootstrap
	}
	e.Name = CertName(name, login.String, zone)
	if e.Groups, err = Groups(ctx, q, deviceID, profile.String, user.String, login.String); err != nil {
		return nil, err
	}
	slices.Sort(e.Groups)
	unsafe, err := UnsafeNetworks(ctx, q, deviceID)
	if err != nil {
		return nil, err
	}
	for _, u := range unsafe {
		e.UnsafeNetworks = append(e.UnsafeNetworks, u.String())
	}
	return e, nil
}

// HostAddrs returns the IPv4 and IPv6 address with host number n (plans/15: the same host number in both). It is
// here, not in the state machine, because the signer uses it and the binary for MIPS has no SQLite (plans/09).
func HostAddrs(p4, p6 netip.Prefix, n uint32) (netip.Addr, netip.Addr, error) {
	size := uint64(1) << (32 - p4.Bits())
	if n == 0 || uint64(n) >= size-1 { // not the network address, not the broadcast address
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("host number %d outside %s", n, p4)
	}
	b4 := p4.Addr().As4()
	v4 := binary.BigEndian.Uint32(b4[:]) + n
	binary.BigEndian.PutUint32(b4[:], v4)
	b6 := p6.Addr().As16()
	binary.BigEndian.PutUint64(b6[8:], uint64(n))
	return netip.AddrFrom4(b4), netip.AddrFrom16(b6), nil
}

// LeaseAddrs returns the addresses of host number n in the networks cidr4 and cidr6 (the check of the signer, plan
// 30 step 3).
func LeaseAddrs(cidr4, cidr6 string, n uint32) (netip.Addr, netip.Addr, error) {
	p4, err4 := netip.ParsePrefix(cidr4)
	p6, err6 := netip.ParsePrefix(cidr6)
	if err4 != nil || err6 != nil || !p4.Addr().Is4() || p4 != p4.Masked() || !p6.Addr().Is6() || p6.Addr().Is4In6() ||
		p6 != p6.Masked() || p6.Bits() > 64 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("the networks %q and %q", cidr4, cidr6)
	}
	return HostAddrs(p4, p6, n)
}

// LeasePrefix is the prefix of the subject of the entitlement of the IP pool lease of a node.
const LeasePrefix = "lease:"

// tokenEntitlement is the entitlement of a profile token for the enrollment without quorum (plan 30, step 3): a
// valid token without a fixed address, its proof key, mode and end, and the groups of a new device of its profile.
func tokenEntitlement(ctx context.Context, q Querier, tokenID string) (*raftv1.Entitlement, error) {
	var netID, zone, kind, mode string
	var profile sql.NullString
	var hash, proof []byte
	var expires int64
	var revoked, host sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT n.id, n.dns_zone, t.kind, t.approval_mode, t.profile_id, t.hash, t.proof_pubkey,
			t.expires_ms, t.revoked_ms, t.host_number
		FROM tokens t JOIN networks n ON n.id = t.network_id WHERE t.id = ?`, tokenID).
		Scan(&netID, &zone, &kind, &mode, &profile, &hash, &proof, &expires, &revoked, &host)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (kind != "profile" || revoked.Valid || host.Valid || len(proof) == 0)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e := &raftv1.Entitlement{Version: 1, Kind: "token", NetworkId: netID, SubjectId: tokenID, TokenHash: hash,
		ProofPubkey: proof, ApprovalMode: mode, ExpiresMs: expires, Zone: zone}
	switch mode {
	case "auto":
		if e.Groups, err = Groups(ctx, q, "", profile.String, "", ""); err != nil {
			return nil, err
		}
		slices.Sort(e.Groups)
	case "auto-restricted":
		e.Groups = []string{policy.GroupNewDevice}
	}
	return e, nil
}

// leaseEntitlement is the entitlement of the IP pool lease of a node (plan 30, step 3).
func leaseEntitlement(ctx context.Context, q Querier, nodeID string) (*raftv1.Entitlement, error) {
	var netID, cidr4, cidr6 string
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6 FROM nodes s JOIN networks n ON n.id = s.network_id
		WHERE s.id = ? AND s.state = 'active'`, nodeID).Scan(&netID, &cidr4, &cidr6)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT host_number FROM ip_leases WHERE network_id = ? AND node_id = ? ORDER BY host_number`,
		netID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	e := &raftv1.Entitlement{Version: 1, Kind: "lease", NetworkId: netID, SubjectId: LeasePrefix + nodeID, Cidr4: cidr4, Cidr6: cidr6}
	for rows.Next() {
		var h uint32
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		e.Hosts = append(e.Hosts, h)
	}
	if err := rows.Err(); err != nil || len(e.Hosts) == 0 {
		return nil, err
	}
	return e, nil
}

// nodeEntitlement is the entitlement of the certificate of a server node (NodeCertificate): the node ID as the
// name, its addresses, its groups and unsafe networks, its Nebula key (from its version report).
func nodeEntitlement(ctx context.Context, q Querier, nodeID string) (*raftv1.Entitlement, error) {
	var netID, cidr4, cidr6, ip4, ip6, state string
	var pub []byte
	err := q.QueryRowContext(ctx, `SELECT n.id, n.cidr4, n.cidr6, s.ip4, s.ip6, s.state, s.nebula_pubkey
		FROM nodes s JOIN networks n ON n.id = s.network_id WHERE s.id = ?`, nodeID).
		Scan(&netID, &cidr4, &cidr6, &ip4, &ip6, &state, &pub)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (state != "active" || len(pub) == 0)) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e := &raftv1.Entitlement{Version: 1, NetworkId: netID, SubjectId: nodeID, Name: nodeID, NebulaPubkey: pub, Operational: true}
	for _, p := range [][2]string{{ip4, cidr4}, {ip6, cidr6}} {
		a, err := netip.ParseAddr(p[0])
		if err != nil {
			return nil, err
		}
		c, err := netip.ParsePrefix(p[1])
		if err != nil {
			return nil, err
		}
		e.Networks = append(e.Networks, netip.PrefixFrom(a, c.Bits()).String())
	}
	if e.Groups, err = NodeGroups(ctx, q, nodeID); err != nil {
		return nil, err
	}
	slices.Sort(e.Groups)
	unsafe, err := NodeUnsafeNetworks(ctx, q, nodeID)
	if err != nil {
		return nil, err
	}
	for _, u := range unsafe {
		e.UnsafeNetworks = append(e.UnsafeNetworks, u.String())
	}
	return e, nil
}

// SameEntitlement reports whether a and b have the same content (without the voter, the time and the end).
func SameEntitlement(a, b *raftv1.Entitlement) bool {
	strip := func(e *raftv1.Entitlement) *raftv1.Entitlement {
		c := proto.Clone(e).(*raftv1.Entitlement)
		c.VoterId, c.TimeMs, c.ValidUntilMs = "", 0, 0
		return c
	}
	return a != nil && b != nil && proto.Equal(strip(a), strip(b))
}

// SignedValidity is the validity of a signature on an entitlement whose subject has the staleness limit d
// (EntitlementValidity): 1.5 × d, at most EntitlementLimit. A voter signs again when less than ResignBelow is left,
// so that the signatures in the replica of a node outlive its staleness limit when the node loses the quorum (the
// renewals stop at the staleness limit, not earlier; ADR-0052).
func SignedValidity(d time.Duration) time.Duration { return min(d*3/2, EntitlementLimit) }

// ResignBelow is the remaining validity of a signature under which the voter signs again: 5/6 of SignedValidity
// (1.25 × d).
func ResignBelow(d time.Duration) time.Duration { return SignedValidity(d) * 5 / 6 }

// EntitlementValidity is the longest validity of a signature on the entitlement of a device: max_replica_staleness
// (plan 08 G3; 0: the outage budget of the profile; off: EntitlementLimit), at most EntitlementLimit.
func EntitlementValidity(ctx context.Context, q Querier, subjectID string) (time.Duration, error) {
	var setting int64
	var budget sql.NullInt64
	// A server node has no profile: the setting of the network, or the default outage budget.
	err := q.QueryRowContext(ctx, `SELECT n.max_replica_staleness_ms, p.outage_budget_ms FROM networks n
		LEFT JOIN devices d ON d.network_id = n.id AND d.id = ? LEFT JOIN profiles p ON p.id = d.owner_profile_id
		LIMIT 1`, subjectID).Scan(&setting, &budget)
	if err != nil {
		return 0, err
	}
	d := time.Duration(setting) * time.Millisecond
	switch {
	case setting < 0:
		d = EntitlementLimit
	case setting == 0:
		d = pki.DefaultOutageBudget // a device of a user, a server node
		if budget.Valid {
			d = time.Duration(budget.Int64) * time.Millisecond
		}
	}
	return min(d, EntitlementLimit), nil
}
