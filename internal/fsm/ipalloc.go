package fsm

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// FirstDeviceHost is the lowest host number of a device; 1–15 are for nodes and lighthouses (plans/15).
const FirstDeviceHost = 16

// ErrPoolFull means that the network has no free host number.
var ErrPoolFull = errors.New("fsm: no free IP address in the network")

// Querier is *sql.DB or *sql.Tx.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// NextDeviceAddrs returns the lowest free device host number of the network at nowMs and its two addresses. The
// leader calls it before it makes an EnrollDevice command; Apply checks the choice again. An address is free if
// it was never used, or if it was released and its reuse time has come (no early reuse, plans/15).
func NextDeviceAddrs(ctx context.Context, q Querier, networkID string, nowMs int64) (n uint32, ip4, ip6 netip.Addr, err error) {
	var c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT cidr4, cidr6 FROM networks WHERE id = ?`, networkID).Scan(&c4, &c6); err != nil {
		return 0, ip4, ip6, err
	}
	p4, err := parseCIDR4(c4)
	if err != nil {
		return 0, ip4, ip6, err
	}
	p6, err := parseCIDR6(c6)
	if err != nil {
		return 0, ip4, ip6, err
	}
	hosts, err := freeHosts(ctx, q, networkID, nowMs, 1, "")
	if err != nil {
		return 0, ip4, ip6, err
	}
	if len(hosts) == 0 {
		return 0, ip4, ip6, ErrPoolFull
	}
	next := hosts[0]
	ip4, ip6, err = hostAddrs(p4, p6, next)
	if err != nil {
		return 0, ip4, ip6, ErrPoolFull
	}
	return next, ip4, ip6, nil
}

// hostNumber returns the host number of ip4 in p4 and the parsed addresses, and checks that ip6 has the same host number in p6.
func hostNumber(p4, p6 netip.Prefix, ip4, ip6 string) (uint32, netip.Addr, netip.Addr, error) {
	a4, err4 := netip.ParseAddr(ip4)
	a6, err6 := netip.ParseAddr(ip6)
	if err4 != nil || err6 != nil || !a4.Is4() || !p4.Contains(a4) {
		return 0, a4, a6, reject("ip4 %q or ip6 %q invalid or outside the network", ip4, ip6)
	}
	b, base := a4.As4(), p4.Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n -= uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	w4, w6, err := hostAddrs(p4, p6, n)
	if err != nil {
		return 0, a4, a6, err
	}
	if w4 != a4 || w6 != a6 {
		return 0, a4, a6, reject("ip6 %q does not have the host number of ip4 %q", ip6, ip4)
	}
	return n, a4, a6, nil
}

// allocateDeviceHost gives host number n to the device. It refuses an address that is held, or that was released
// and is not yet free at nowMs (unless ignoreReuse: the address of a replaced device, question 168).
func allocateDeviceHost(ctx context.Context, a *apply, networkID string, n uint32, deviceID string, nowMs int64,
	ignoreReuse bool) error {
	if n < FirstDeviceHost {
		return reject("host number %d is for nodes", n)
	}
	var holder sql.NullString
	var reuse sql.NullInt64
	err := a.tx.QueryRowContext(ctx, `SELECT coalesce(device_id, node_id), reuse_after_ms FROM ip_allocations
		WHERE network_id = ? AND host_number = ?`, networkID, n).Scan(&holder, &reuse)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = a.tx.ExecContext(ctx, `INSERT INTO ip_allocations VALUES (?, ?, ?, NULL, NULL)`, networkID, n, deviceID)
		return err
	case err != nil:
		return err
	case holder.Valid:
		return reject("host number %d is in use", n)
	case reuse.Int64 > nowMs && !ignoreReuse:
		return reject("host number %d is not free before %d (no early reuse)", n, reuse.Int64)
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE ip_allocations SET device_id = ?, reuse_after_ms = NULL
		WHERE network_id = ? AND host_number = ?`, deviceID, networkID, n)
	return err
}

// freeHosts returns up to count free device host numbers, the lowest first: never used, or released with a reuse
// time at or before nowMs, and not in an IP pool lease (plans/07) of another node than owner. The list ends at
// the end of the network.
func freeHosts(ctx context.Context, q Querier, networkID string, nowMs int64, count int, owner string) ([]uint32, error) {
	return findFreeHosts(ctx, q, networkID, nowMs, count, owner, false)
}

// findFreeHosts is freeHosts; top: the highest free host numbers first (the IP pool leases, so that the normal
// allocation keeps its numbers from the bottom).
func findFreeHosts(ctx context.Context, q Querier, networkID string, nowMs int64, count int, owner string, top bool) ([]uint32, error) {
	var c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT cidr4, cidr6 FROM networks WHERE id = ?`, networkID).Scan(&c4, &c6); err != nil {
		return nil, err
	}
	p4, err := parseCIDR4(c4)
	if err != nil {
		return nil, err
	}
	p6, err := parseCIDR6(c6)
	if err != nil {
		return nil, err
	}
	used := map[uint32]bool{}
	rows, err := q.QueryContext(ctx, `SELECT host_number FROM ip_allocations WHERE network_id = ? AND host_number >= ?
		AND (device_id IS NOT NULL OR node_id IS NOT NULL OR reuse_after_ms > ?)
		UNION SELECT host_number FROM ip_leases WHERE network_id = ? AND node_id != ?
		UNION SELECT host_number FROM tokens WHERE network_id = ? AND host_number IS NOT NULL`+validToken+`
		UNION SELECT host_number FROM k8s_proxies WHERE network_id = ?`,
		networkID, FirstDeviceHost, nowMs, networkID, owner, networkID, nowMs, networkID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h uint32
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return nil, err
		}
		used[h] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []uint32
	if top {
		last := uint32(1)<<(32-p4.Bits()) - 2 // without the broadcast address
		for h := last; h >= FirstDeviceHost && len(out) < count; h-- {
			if _, _, err := hostAddrs(p4, p6, h); err == nil && !used[h] {
				out = append(out, h)
			}
		}
		return out, nil
	}
	for h := uint32(FirstDeviceHost); len(out) < count; h++ {
		if _, _, err := hostAddrs(p4, p6, h); err != nil {
			break // the end of the network
		}
		if !used[h] {
			out = append(out, h)
		}
	}
	return out, nil
}

// maxLease is the largest IP pool lease of a node.
const maxLease = 256

// applyLeaseIPPool tops the IP pool lease of the signing node up to count addresses (plans/07): the lowest free
// device addresses that are not leased. Node-signed by an active node.
func applyLeaseIPPool(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.LeaseIPPool{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed LeaseIPPool")
	}
	if p.GetCount() < 1 || p.GetCount() > maxLease || p.GetTimeMs() <= 0 {
		return reject("lease of %d addresses (1 to %d), time_ms %d", p.GetCount(), maxLease, p.GetTimeMs())
	}
	var have int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM ip_leases WHERE network_id = ? AND node_id = ?`, net.id,
		a.env.GetSigner()).Scan(&have); err != nil {
		return err
	}
	want := int(p.GetCount())
	// Question 175: at most 1/8 of the free device addresses (the own lease counts as free), at least 1: a small
	// network keeps most addresses for the normal allocation and for the fixed addresses of tokens.
	if on, err := gateOpen(ctx, a, featureLeaseSize); err != nil {
		return err
	} else if on {
		limit, err := LeaseLimit(ctx, a.tx, net.id, a.env.GetSigner(), want, p.GetTimeMs())
		if err != nil {
			return err
		}
		want = limit
	}
	need := want - have
	if need <= 0 {
		return nil
	}
	// Free hosts that are not leased (the own lease is excluded too: owner "" matches no node), from the top.
	hosts, err := findFreeHosts(ctx, a.tx, net.id, p.GetTimeMs(), need, "", true)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO ip_leases VALUES (?, ?, ?)`, net.id, h, a.env.GetSigner()); err != nil {
			return err
		}
	}
	return nil
}

// HostAddrs returns the two addresses of a host number of the network.
func HostAddrs(ctx context.Context, q Querier, networkID string, n uint32) (netip.Addr, netip.Addr, error) {
	var c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT cidr4, cidr6 FROM networks WHERE id = ?`, networkID).Scan(&c4, &c6); err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	p4, err := parseCIDR4(c4)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	p6, err := parseCIDR6(c6)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	return hostAddrs(p4, p6, n)
}

// tokenAddress checks the fixed address of a new token (plan 31, question 168) and returns its host number, or nil
// without an address: only a single-use token; an address of the network and not of a node; not in use, not in
// the reuse time, not in the IP pool lease of a node, and not reserved by another valid token.
func (c *changeSet) tokenAddress(ctx context.Context, o *raftv1.CreateToken) (any, error) {
	if o.GetIp4() == "" {
		return nil, nil
	}
	if o.GetMaxUses() != 1 {
		return nil, reject("a token with an address must be single-use (max uses 1)")
	}
	var c4, c6 string
	if err := c.tx.QueryRowContext(ctx, `SELECT cidr4, cidr6 FROM networks WHERE id = ?`, c.net.id).Scan(&c4, &c6); err != nil {
		return nil, err
	}
	p4, err := parseCIDR4(c4)
	if err != nil {
		return nil, err
	}
	p6, err := parseCIDR6(c6)
	if err != nil {
		return nil, err
	}
	a4, err := netip.ParseAddr(o.GetIp4())
	if err != nil || !a4.Is4() {
		return nil, reject("token address %q is not an IPv4 address", o.GetIp4())
	}
	if !p4.Contains(a4) {
		return nil, reject("token address %s is outside the network %s", a4, p4)
	}
	b, base := a4.As4(), p4.Addr().As4()
	h := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) -
		(uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3]))
	if h < FirstDeviceHost {
		return nil, reject("token address %s is for nodes", a4)
	}
	if _, _, err := hostAddrs(p4, p6, h); err != nil {
		return nil, reject("token address %s: %v", a4, err)
	}
	// Question 175: an address in the IP pool lease of a node: the token reserves it, and the join waits until the
	// node releases it (ReleaseLeaseHost).
	ignoreLease, err := gateOpen(ctx, c.apply, featureLeaseRelease)
	if err != nil {
		return nil, err
	}
	free, err := hostFree(ctx, c.tx, c.net.id, h, c.now, ignoreLease)
	if err != nil {
		return nil, err
	}
	if free != "" {
		return nil, reject("token address %s is %s", a4, free)
	}
	return int64(h), nil
}

// hostFree returns "" when the device host number h is free at nowMs, else why not: in use, in the reuse time,
// in the IP pool lease of a node (unless ignoreLease), or reserved by a valid token.
func hostFree(ctx context.Context, q Querier, networkID string, h uint32, nowMs int64, ignoreLease bool) (string, error) {
	var held, reuse sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT device_id IS NOT NULL OR node_id IS NOT NULL, reuse_after_ms FROM ip_allocations
		WHERE network_id = ? AND host_number = ?`, networkID, h).Scan(&held, &reuse)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return "", err
	case held.Int64 == 1:
		return "in use", nil
	case reuse.Valid && reuse.Int64 > nowMs:
		return "not free before the end of its reuse time", nil
	}
	var node string
	switch err := q.QueryRowContext(ctx, `SELECT node_id FROM ip_leases WHERE network_id = ? AND host_number = ?`,
		networkID, h).Scan(&node); {
	case err == nil && ignoreLease:
	case err == nil:
		return "in the IP pool lease of node " + node, nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", err
	}
	var tok string
	switch err := q.QueryRowContext(ctx, `SELECT id FROM tokens WHERE network_id = ? AND host_number = ?`+validToken,
		networkID, h, nowMs).Scan(&tok); {
	case err == nil:
		return "reserved by token " + tok, nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", err
	}
	var proxy string // plan 56 §5.4: the address of the device of a publication (the table is empty before its gate)
	switch err := q.QueryRowContext(ctx, `SELECT name FROM k8s_proxies WHERE network_id = ? AND host_number = ?`,
		networkID, h).Scan(&proxy); {
	case err == nil:
		return "reserved by the Kubernetes Service " + proxy, nil
	case !errors.Is(err, sql.ErrNoRows):
		return "", err
	}
	return "", nil
}

// validToken is the condition of a token that can still enroll a device (its argument: the time).
const validToken = ` AND revoked_ms IS NULL AND expires_ms > ? AND (max_uses = 0 OR uses < max_uses)`

// TokenAddress returns the host number of the fixed address of the token with the hash, if it has one (the leader
// uses it for the enrollment).
func TokenAddress(ctx context.Context, q Querier, hash []byte) (uint32, bool, error) {
	var h sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT host_number FROM tokens WHERE hash = ?`, hash).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !h.Valid) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uint32(h.Int64), true, nil
}

// DeviceAddrs returns the two addresses of device host number h in the network.
func DeviceAddrs(ctx context.Context, q Querier, networkID string, h uint32) (ip4, ip6 netip.Addr, err error) {
	var c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT cidr4, cidr6 FROM networks WHERE id = ?`, networkID).Scan(&c4, &c6); err != nil {
		return ip4, ip6, err
	}
	p4, err := parseCIDR4(c4)
	if err != nil {
		return ip4, ip6, err
	}
	p6, err := parseCIDR6(c6)
	if err != nil {
		return ip4, ip6, err
	}
	return hostAddrs(p4, p6, h)
}

// replacedDevice is the revoked device that a token replaces (question 168).
type replacedDevice struct {
	kind, user, profile, name string
	host                      uint32
}

// replacedDevice checks a token that replaces a device: the role admin, a single-use token
// without an own address, a revoked device of the network (its certificates are on the blocklist), no device with
// its name, and its address not taken: not in use, not in the IP pool lease of a node, not reserved by another
// valid token. The reuse time of the address does not apply: the certificates with it are on the blocklist.
func (c *changeSet) replacedDevice(ctx context.Context, o *raftv1.CreateToken) (*replacedDevice, error) {
	if err := c.require(rolesAdmin, "CreateToken (replace a device)"); err != nil {
		return nil, err
	}
	if o.GetMaxUses() != 1 || o.GetIp4() != "" {
		return nil, reject("a token that replaces a device must be single-use and has the address of the device")
	}
	d := &replacedDevice{}
	var state string
	var user, profile sql.NullString
	err := c.tx.QueryRowContext(ctx, `SELECT name, state, owner_user_id, owner_profile_id, host_number FROM devices
		WHERE id = ? AND network_id = ?`, o.GetReplacesDeviceId(), c.net.id).Scan(&d.name, &state, &user, &profile, &d.host)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, reject("no device %q", o.GetReplacesDeviceId())
	}
	if err != nil {
		return nil, err
	}
	if state != "revoked" {
		return nil, reject("device %s is not revoked: revoke it first (its certificates go on the blocklist)", d.name)
	}
	d.kind, d.user, d.profile = "profile", user.String, profile.String
	if user.Valid {
		d.kind = "user"
	}
	if (o.GetKind() != "" && o.GetKind() != d.kind) || (o.GetUserId() != "" && o.GetUserId() != d.user) ||
		(o.GetProfileId() != "" && o.GetProfileId() != d.profile) {
		return nil, reject("the token for device %s must be of its owner", d.name)
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM devices WHERE network_id = ? AND name = ? AND state <> 'revoked'`,
		c.net.id, d.name); err != nil {
		return nil, err
	} else if ok {
		return nil, reject("another device has the name %s", d.name)
	}
	why, err := hostFree(ctx, c.tx, c.net.id, d.host, c.now, false)
	if err != nil {
		return nil, err
	}
	if why != "" && !strings.HasPrefix(why, "not free before") {
		return nil, reject("the address of device %s is %s", d.name, why)
	}
	return d, nil
}

// LeaseLimit returns the size of the IP pool lease of the node at nowMs (question 175): want, but at most 1/8 of
// the free device addresses of the network (the own lease of the node counts as free), and at least 1.
func LeaseLimit(ctx context.Context, q Querier, networkID, nodeID string, want int, nowMs int64) (int, error) {
	var c4 string
	if err := q.QueryRowContext(ctx, `SELECT cidr4 FROM networks WHERE id = ?`, networkID).Scan(&c4); err != nil {
		return 0, err
	}
	p4, err := parseCIDR4(c4)
	if err != nil {
		return 0, err
	}
	hosts := int64(1)<<(32-p4.Bits()) - 1 - FirstDeviceHost // FirstDeviceHost to the last host (not the broadcast)
	var taken int64
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM (
		SELECT host_number FROM ip_allocations WHERE network_id = ? AND host_number >= ?
			AND (device_id IS NOT NULL OR node_id IS NOT NULL OR reuse_after_ms > ?)
		UNION SELECT host_number FROM ip_leases WHERE network_id = ? AND node_id != ?
		UNION SELECT host_number FROM tokens WHERE network_id = ? AND host_number IS NOT NULL`+validToken+`
		UNION SELECT host_number FROM k8s_proxies WHERE network_id = ?)`,
		networkID, FirstDeviceHost, nowMs, networkID, nodeID, networkID, nowMs, networkID).Scan(&taken); err != nil {
		return 0, err
	}
	limit := max((hosts-taken)/8, 1)
	return int(min(int64(want), limit)), nil
}

// LeaseHolder returns the node whose IP pool lease has the fixed address of the valid token with the hash (the join
// waits until the node releases it; question 175); empty: none.
func LeaseHolder(ctx context.Context, q Querier, hash []byte) (string, error) {
	var node string
	err := q.QueryRowContext(ctx, `SELECT l.node_id FROM tokens t JOIN ip_leases l ON l.network_id = t.network_id
		AND l.host_number = t.host_number WHERE t.hash = ? AND t.revoked_ms IS NULL`, hash).Scan(&node)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return node, err
}

// LeaseRequests returns the host numbers in the IP pool lease of the node that valid tokens reserve (question 175):
// the node releases them, or refuses when it used them offline.
func LeaseRequests(ctx context.Context, q Querier, nodeID string, nowMs int64) ([]uint32, error) {
	rows, err := q.QueryContext(ctx, `SELECT l.host_number FROM ip_leases l JOIN tokens t ON t.network_id = l.network_id
		AND t.host_number = l.host_number WHERE l.node_id = ?`+strings.ReplaceAll(validToken, " revoked_ms", " t.revoked_ms")+`
		ORDER BY l.host_number`, nodeID, nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint32
	for rows.Next() {
		var h uint32
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// applyReleaseLeaseHost applies the answer of a node to the tokens with a fixed address in its lease (question
// 175): a released address leaves the lease; a refused address stays (the node used it offline), and the tokens
// with it are revoked.
func applyReleaseLeaseHost(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ReleaseLeaseHost{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ReleaseLeaseHost")
	}
	if n := len(p.GetReleased()) + len(p.GetRefused()); n == 0 || n > maxLease {
		return reject("%d addresses (1 to %d)", n, maxLease)
	}
	mine := func(h uint32) error {
		ok, err := (&changeSet{apply: a}).exists(ctx, `SELECT 1 FROM ip_leases WHERE network_id = ? AND host_number = ?
			AND node_id = ?`, net.id, h, a.env.GetSigner())
		if err != nil {
			return err
		}
		if !ok {
			return reject("host number %d is not in the lease of node %s", h, a.env.GetSigner())
		}
		return nil
	}
	for _, h := range p.GetReleased() {
		if err := mine(h); err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM ip_leases WHERE network_id = ? AND host_number = ?`, net.id, h); err != nil {
			return err
		}
	}
	for _, h := range p.GetRefused() {
		if err := mine(h); err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE tokens SET revoked_ms = ? WHERE network_id = ? AND host_number = ?
			AND revoked_ms IS NULL`, max(a.env.GetSubmittedMs(), 1), net.id, h); err != nil {
			return err
		}
	}
	return nil
}
