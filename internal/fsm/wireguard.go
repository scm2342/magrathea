package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// featureDocWireGuard: the object type wireguard of the network document (plan 58 §6): a node of an older release
// refuses a document, a proposer and a managed scope with it.
const featureDocWireGuard = "config/document-wireguard"

// The WireGuard bridge (plan 58, ADR-0090): the ranges, the gate, the bridges, the offers and the peers.

// MaxWireGuardLifetime is the longest validity of a WireGuard peer after its last confirmation (plan 58 §6).
const MaxWireGuardLifetime = 90 * 24 * time.Hour

// maxWireGuardQuota is the highest value of wireguard_peers_per_user.
const maxWireGuardQuota = 100

// The sizes of the pools of a bridge: an IPv4 /24 and an IPv6 /64 (plan 58 §2).
const (
	wireGuardPool4 = 24
	wireGuardPool6 = 64
)

// wireGuardRanges are the ranges of the network; both invalid (zero) when the network has none.
type wireGuardRanges struct{ v4, v6 netip.Prefix }

func (c *changeSet) wireGuardRanges(ctx context.Context) (wireGuardRanges, error) {
	return loadWireGuardRanges(ctx, c.tx, c.net.id)
}

func loadWireGuardRanges(ctx context.Context, q Querier, networkID string) (wireGuardRanges, error) {
	var r wireGuardRanges
	var c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT wireguard_cidr4, wireguard_cidr6 FROM networks WHERE id = ?`,
		networkID).Scan(&c4, &c6); err != nil {
		return r, err
	}
	if c4 == "" {
		return r, nil
	}
	var err error
	if r.v4, err = netip.ParsePrefix(c4); err != nil {
		return r, err
	}
	r.v6, err = netip.ParsePrefix(c6)
	return r, err
}

// overlaps returns the range that overlaps p, or an invalid prefix.
func (r wireGuardRanges) overlaps(p netip.Prefix) netip.Prefix {
	for _, w := range []netip.Prefix{r.v4, r.v6} {
		if w.IsValid() && w.Overlaps(p) {
			return w
		}
	}
	return netip.Prefix{}
}

// parseWireGuardRange checks one range: a network address of the family, with room for the pools.
func parseWireGuardRange(s string, v6 bool) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, reject("WireGuard range %q: %v", s, err)
	}
	if p != p.Masked() {
		return p, reject("WireGuard range %s: not a network address (%s)", p, p.Masked())
	}
	if !v6 && (!p.Addr().Is4() || p.Bits() < 8 || p.Bits() > wireGuardPool4) {
		return p, reject("IPv4 range %s: an IPv4 network of /8 to /%d (each bridge gets a /%d)", p, wireGuardPool4,
			wireGuardPool4)
	}
	if v6 && (!p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() < 32 || p.Bits() > wireGuardPool6) {
		return p, reject("IPv6 range %s: an IPv6 network of /32 to /%d (each bridge gets a /%d)", p, wireGuardPool6,
			wireGuardPool6)
	}
	for _, pub := range policy.PublicRanges() {
		if pub.Overlaps(p) {
			return p, reject("WireGuard range %s overlaps the public range %s: the exit nodes have the public ranges "+
				"(question 496); use a private range (for example 10.0.0.0/8, 100.64.0.0/10 or fd00::/8)", p, pub)
		}
	}
	return p, nil
}

// setWireGuardRanges sets the ranges of the network (risk class critical). Both empty: no ranges.
func (c *changeSet) setWireGuardRanges(ctx context.Context, o *raftv1.SetWireGuardRanges) error {
	if err := c.require(rolesAdmin, "SetWireGuardRanges"); err != nil {
		return err
	}
	if (o.GetCidr4() == "") != (o.GetCidr6() == "") {
		return reject("WireGuard: both ranges (IPv4 and IPv6), or none")
	}
	var gate int64
	if err := c.tx.QueryRowContext(ctx, `SELECT wireguard_max_lifetime_ms FROM networks WHERE id = ?`,
		c.net.id).Scan(&gate); err != nil {
		return err
	}
	if gate != 0 {
		return reject("WireGuard: the ranges change only while the gate is off (magrathea admin wireguard gate 0)")
	}
	if held, err := c.exists(ctx, `SELECT 1 FROM wireguard_bridges WHERE network_id = ? AND (deleted_ms IS NULL
		OR pool_reuse_after_ms > ?)`, c.net.id, c.now); err != nil {
		return err
	} else if held {
		return reject("WireGuard: the ranges change only when no bridge has a pool (also a bridge deleted in the last " +
			"30 days)")
	}
	if o.GetCidr4() == "" {
		return c.exec(ctx, `UPDATE networks SET wireguard_cidr4 = '', wireguard_cidr6 = '' WHERE id = ?`, c.net.id)
	}
	p4, err := parseWireGuardRange(o.GetCidr4(), false)
	if err != nil {
		return err
	}
	p6, err := parseWireGuardRange(o.GetCidr6(), true)
	if err != nil {
		return err
	}
	for _, s := range []string{c.net.cidr4, c.net.cidr6} {
		ov, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		for _, p := range []netip.Prefix{p4, p6} {
			if ov.Overlaps(p) {
				return reject("WireGuard range %s overlaps the overlay network %s", p, ov)
			}
		}
	}
	rows, err := c.tx.QueryContext(ctx, `SELECT name, cidrs FROM routes WHERE network_id = ? ORDER BY name`, c.net.id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, cidrs string
		if err := rows.Scan(&name, &cidrs); err != nil {
			return err
		}
		for _, s := range strings.Split(cidrs, "\n") {
			q, err := netip.ParsePrefix(s)
			if err != nil {
				return err
			}
			for _, p := range []netip.Prefix{p4, p6} {
				if q.Overlaps(p) {
					return reject("WireGuard range %s overlaps %s of the route %s", p, q, name)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE networks SET wireguard_cidr4 = ?, wireguard_cidr6 = ? WHERE id = ?`, p4.String(),
		p6.String(), c.net.id)
}

// setWireGuardGate turns the gate on or off (risk class critical to turn it on). The gate needs the ranges and the
// gate of the exit nodes (question 496): else an exit node could send as a peer.
func (c *changeSet) setWireGuardGate(ctx context.Context, o *raftv1.SetWireGuardGate) error {
	if err := c.require(rolesAdmin, "SetWireGuardGate"); err != nil {
		return err
	}
	d := time.Duration(o.GetMaxLifetimeMs()) * time.Millisecond
	if d != 0 && (d < 24*time.Hour || d > MaxWireGuardLifetime) {
		return reject("WireGuard: maximum lifetime %v (0: off, else 1 to 90 days)", d)
	}
	if q := o.GetPeersPerUser(); q < 0 || q > maxWireGuardQuota {
		return reject("WireGuard: %d peers for each user (0 to %d)", q, maxWireGuardQuota)
	}
	if d != 0 {
		r, err := c.wireGuardRanges(ctx)
		if err != nil {
			return err
		}
		if !r.v4.IsValid() {
			return reject("WireGuard: the network has no wireguard range (magrathea admin wireguard range)")
		}
		on, err := gateOpen(ctx, c.apply, featureExitPublicRanges)
		if err != nil {
			return err
		}
		if !on {
			return reject("WireGuard: the gate %s is off: each server node needs release 0.50 (the certificates of "+
				"the exit nodes with only the public ranges, question 496)", featureExitPublicRanges)
		}
	}
	return c.exec(ctx, `UPDATE networks SET wireguard_max_lifetime_ms = ?, wireguard_peers_per_user = ? WHERE id = ?`,
		o.GetMaxLifetimeMs(), o.GetPeersPerUser(), c.net.id)
}

// wireGuardRangesBefore and wireGuardGateBefore return the values as operations (for the undo operations).
func wireGuardRangesBefore(ctx context.Context, q Querier) (*raftv1.SetWireGuardRanges, error) {
	o := &raftv1.SetWireGuardRanges{}
	err := q.QueryRowContext(ctx, `SELECT wireguard_cidr4, wireguard_cidr6 FROM networks`).Scan(&o.Cidr4, &o.Cidr6)
	return o, err
}

func wireGuardGateBefore(ctx context.Context, q Querier) (*raftv1.SetWireGuardGate, error) {
	o := &raftv1.SetWireGuardGate{}
	err := q.QueryRowContext(ctx, `SELECT wireguard_max_lifetime_ms, wireguard_peers_per_user FROM networks`).Scan(
		&o.MaxLifetimeMs, &o.PeersPerUser)
	return o, err
}

// wireGuardWarnings are the notes of the review on the WireGuard bridge (plan 58 §8).
func wireGuardWarnings(ops []*raftv1.Operation) []string {
	var out []string
	for _, op := range ops {
		if v, ok := op.GetOp().(*raftv1.Operation_PutWireGuardBridge); ok {
			where := "its host"
			if v.PutWireGuardBridge.GetNodeId() != "" {
				where = "the server node " + v.PutWireGuardBridge.GetNodeId() + " (a CA host, with a public WireGuard port)"
			}
			out = append(out, fmt.Sprintf("WireGuard bridge %s: root on %s reads the traffic of its peers and can send "+
				"as them inside its pools (plan 58 §8)", v.PutWireGuardBridge.GetName(), where))
		}
		if v, ok := op.GetOp().(*raftv1.Operation_SetWireGuardOffer); ok && !v.SetWireGuardOffer.GetClear() {
			if v.SetWireGuardOffer.GetGroups() == "inherit" {
				out = append(out, "WireGuard offer: the peers get the groups of their owners, as their devices, with the "+
					"weaker guarantees of a device without an agent (plan 58 §8)")
			}
			if v.SetWireGuardOffer.GetApproval() == "none" {
				out = append(out, "WireGuard offer: the users add peers without an approval, up to the quota (question "+
					"498)")
			}
		}
		if v, ok := op.GetOp().(*raftv1.Operation_SetWireGuardGate); ok && v.SetWireGuardGate.GetMaxLifetimeMs() > 0 {
			out = append(out, fmt.Sprintf("WireGuard peers on: devices with a standard WireGuard client, valid up to %d "+
				"days after their last confirmation; a bridge decrypts their traffic, and they have no agent (no managed "+
				"settings, no kill switch, no protection of the key). Certificates of exit nodes from before release "+
				"0.50 have 0.0.0.0/0 until their end (plan 58 §8)",
				v.SetWireGuardGate.GetMaxLifetimeMs()/(24*time.Hour).Milliseconds()))
		}
	}
	return out
}

// wireGuardPoolHold is the time after the deletion of a bridge in which its pool is not given again: the quarantine
// of the addresses of its peers (plan 58 §6). The certificate of its identity ends before it.
const wireGuardPoolHold = 30 * 24 * time.Hour

// heldForBridge is the reuse_after_ms of the address of a bridge identity while the bridge exists (ip_allocations
// has no bridge column: a row without a device and a node that is not free).
const heldForBridge int64 = math.MaxInt64

// maxWireGuardPools is the most pools of a network (the ranges can have more).
const maxWireGuardPools = 1 << 16

// poolCount is the number of pools in the ranges.
func (r wireGuardRanges) poolCount() int {
	n4, n6 := wireGuardPool4-r.v4.Bits(), wireGuardPool6-r.v6.Bits()
	n := min(n4, n6, 16)
	if n < 0 || !r.v4.IsValid() {
		return 0
	}
	return min(1<<n, maxWireGuardPools)
}

// dnsLabelRE is one label of a DNS name of an endpoint (letters, digits and inner hyphens; no underscore).
var dnsLabelRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// checkEndpoint checks host:port of a bridge (plan 58 §4: the value goes into the wg-quick file of each peer; no
// other characters). The host is an IP address or a DNS name.
func checkEndpoint(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return reject("endpoint %q: host:port (%v)", s, err)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return reject("endpoint %q: the port is 1 to 65535", s)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" || !a.IsValid() {
			return reject("endpoint %q: an address without a zone", s)
		}
		return nil
	}
	if len(host) > 253 || host == "" {
		return reject("endpoint %q: the host name", s)
	}
	for _, l := range strings.Split(host, ".") {
		if !dnsLabelRE.MatchString(l) {
			return reject("endpoint %q: the host name (letters, digits and hyphens)", s)
		}
	}
	return nil
}

// bridgeHost checks the host of a bridge (plan 58 §6): root on the host reads the traffic of the peers, thus a
// service device (a device of a profile), a device of a user with an admin role, or a server node behind the gate of
// ADR-0038. Not an unmanaged device or a proxy of Kubernetes (they have no agent of their own for the bridge).
func (c *changeSet) bridgeHost(ctx context.Context, o *raftv1.PutWireGuardBridge) error {
	switch {
	case (o.GetDeviceId() == "") == (o.GetNodeId() == ""):
		return reject("bridge %s: exactly one of a device and a server node", o.GetName())
	case o.GetNodeId() != "":
		return c.nodeRoutingHost(ctx, o.GetNodeId())
	}
	var user, profile sql.NullString
	err := c.tx.QueryRowContext(ctx, `SELECT owner_user_id, owner_profile_id FROM devices WHERE id = ? AND network_id = ?
		AND state = 'active'`, o.GetDeviceId(), c.net.id).Scan(&user, &profile)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("bridge %s: no active device %s", o.GetName(), o.GetDeviceId())
	} else if err != nil {
		return err
	}
	for _, q := range []string{`SELECT 1 FROM unmanaged_devices WHERE device_id = ?`,
		`SELECT 1 FROM k8s_proxies WHERE device_id = ?`, `SELECT 1 FROM workload_instances WHERE device_id = ?`} {
		if no, err := c.exists(ctx, q, o.GetDeviceId()); err != nil {
			return err
		} else if no {
			return reject("bridge %s: the device %s has no agent of its own (an unmanaged device, a proxy or an "+
				"instance of a workload class)",
				o.GetName(), o.GetDeviceId())
		}
	}
	if profile.Valid {
		return nil
	}
	roles, err := userRoles(ctx, c.apply, user.String)
	if err != nil {
		return err
	}
	if !roles["owner"] && !roles["admin"] {
		return reject("bridge %s: the device of a user without an admin role (root on the host reads the traffic of "+
			"the peers): use a service device, a device of an admin, or a server node", o.GetName())
	}
	return nil
}

// putWireGuardBridge adds or changes a bridge (risk class critical). A new bridge gets the lowest free pool and a
// free address for its identity; a deleted bridge with the same ID comes back with its pool and its address (the
// undo of a deletion).
func (c *changeSet) putWireGuardBridge(ctx context.Context, o *raftv1.PutWireGuardBridge) error {
	if err := c.require(rolesAdmin, "PutWireGuardBridge"); err != nil {
		return err
	}
	switch {
	case !ids.Valid(ids.WireGuardBridge, o.GetId()):
		return reject("bridge ID %q invalid", o.GetId())
	case !validName(o.GetName()):
		return reject("bridge name %q: a DNS label", o.GetName())
	}
	if err := checkEndpoint(o.GetEndpoint()); err != nil {
		return err
	}
	r, err := c.wireGuardRanges(ctx)
	if err != nil {
		return err
	}
	if !r.v4.IsValid() {
		return reject("WireGuard: the network has no wireguard range (magrathea admin wireguard range)")
	}
	var device, node sql.NullString
	var deleted, poolHold sql.NullInt64
	var host int64
	var oldPool string
	err = c.tx.QueryRowContext(ctx, `SELECT device_id, node_id, deleted_ms, host_number, pool, pool_reuse_after_ms
		FROM wireguard_bridges WHERE id = ? AND network_id = ?`, o.GetId(), c.net.id).Scan(&device, &node, &deleted,
		&host, &oldPool, &poolHold)
	existing := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if existing && (device.String != o.GetDeviceId() || node.String != o.GetNodeId()) {
		return reject("bridge %s: the host of a bridge does not change (delete it and add a new one)", o.GetName())
	}
	if err := c.bridgeHost(ctx, o); err != nil {
		return err
	}
	if dup, err := c.exists(ctx, `SELECT 1 FROM wireguard_bridges WHERE network_id = ? AND name = ? AND id <> ?
		AND deleted_ms IS NULL`, c.net.id, o.GetName(), o.GetId()); err != nil {
		return err
	} else if dup {
		return reject("a bridge %q exists", o.GetName())
	}
	if dup, err := c.exists(ctx, `SELECT 1 FROM wireguard_bridges WHERE network_id = ? AND id <> ? AND deleted_ms IS NULL
		AND (device_id = ? OR node_id = ?)`, c.net.id, o.GetId(), o.GetDeviceId(), o.GetNodeId()); err != nil {
		return err
	} else if dup {
		return reject("bridge %s: the host is already a bridge", o.GetName())
	}
	var devArg, nodeArg any
	if o.GetDeviceId() != "" {
		if !existing || deleted.Valid { // ADR-0105 item 2: a new host of a bridge is not in a scope
			if err := c.refuseInScope(ctx, "bridge "+o.GetName(), o.GetDeviceId()); err != nil {
				return err
			}
		}
		devArg = o.GetDeviceId()
	} else {
		nodeArg = o.GetNodeId()
	}
	switch {
	case existing && !deleted.Valid:
		return c.exec(ctx, `UPDATE wireguard_bridges SET name = ?, endpoint = ?, dns_forward = ? WHERE id = ?`,
			o.GetName(), o.GetEndpoint(), o.GetDnsForward(), o.GetId())
	case existing: // the undo of a deletion: the same pool and the same address, only while they are held (S-414)
		if err := c.bridgeHeld(ctx, o, oldPool, poolHold, host); err != nil {
			return err
		}
		if err := c.exec(ctx, `UPDATE ip_allocations SET reuse_after_ms = ? WHERE network_id = ? AND host_number = ?
			AND device_id IS NULL AND node_id IS NULL`, heldForBridge, c.net.id, host); err != nil {
			return err
		}
		return c.exec(ctx, `UPDATE wireguard_bridges SET name = ?, endpoint = ?, dns_forward = ?, deleted_ms = NULL,
			pool_reuse_after_ms = NULL WHERE id = ?`, o.GetName(), o.GetEndpoint(), o.GetDnsForward(), o.GetId())
	}
	used, err := column(ctx, c.tx, `SELECT pool FROM wireguard_bridges WHERE network_id = ? AND (deleted_ms IS NULL
		OR pool_reuse_after_ms > ?)`, c.net.id, c.now)
	if err != nil {
		return err
	}
	taken := map[string]bool{}
	for _, p := range used {
		taken[p] = true
	}
	pool := -1
	for i := 0; i < r.poolCount(); i++ {
		if !taken[strconv.Itoa(i)] {
			pool = i
			break
		}
	}
	if pool < 0 {
		return reject("bridge %s: no free pool in the wireguard ranges %s and %s", o.GetName(), r.v4, r.v6)
	}
	hosts, err := findFreeHosts(ctx, c.tx, c.net.id, c.now, 1, "", false)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return reject("bridge %s: no free address in the overlay network for its identity", o.GetName())
	}
	if err := c.exec(ctx, `INSERT INTO ip_allocations VALUES (?, ?, NULL, NULL, ?) ON CONFLICT (network_id, host_number)
		DO UPDATE SET reuse_after_ms = excluded.reuse_after_ms`, c.net.id, hosts[0], heldForBridge); err != nil {
		return err
	}
	return c.exec(ctx, `INSERT INTO wireguard_bridges (id, network_id, name, device_id, node_id, endpoint, dns_forward,
		pool, host_number, created_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, o.GetId(), c.net.id, o.GetName(), devArg,
		nodeArg, o.GetEndpoint(), o.GetDnsForward(), pool, hosts[0], c.now)
}

// bridgeHeld refuses the undo of the deletion of a bridge when its pool or the address of its identity is not held
// for it now: another bridge or device can have them (S-414).
func (c *changeSet) bridgeHeld(ctx context.Context, o *raftv1.PutWireGuardBridge, pool string, poolHold sql.NullInt64,
	host int64) error {
	if !poolHold.Valid || poolHold.Int64 <= c.now {
		return reject("bridge %s: its pool is not held for it now (add a new bridge)", o.GetName())
	}
	if taken, err := c.exists(ctx, `SELECT 1 FROM wireguard_bridges WHERE network_id = ? AND id <> ? AND
		(pool = ? OR host_number = ?) AND (deleted_ms IS NULL OR pool_reuse_after_ms > ?)`, c.net.id, o.GetId(), pool,
		host, c.now); err != nil {
		return err
	} else if taken {
		return reject("bridge %s: its pool or its address is held for another bridge (add a new bridge)", o.GetName())
	}
	if held, err := c.exists(ctx, `SELECT 1 FROM ip_allocations WHERE network_id = ? AND host_number = ?
		AND device_id IS NULL AND node_id IS NULL AND reuse_after_ms > ?`, c.net.id, host, c.now); err != nil {
		return err
	} else if !held {
		return reject("bridge %s: the address of its identity is not held for it now (add a new bridge)", o.GetName())
	}
	return nil
}

// rekeyWireGuardBridge asks the host of a bridge for new keys (risk class high). The record of the new keys clears it.
func (c *changeSet) rekeyWireGuardBridge(ctx context.Context, o *raftv1.RekeyWireGuardBridge) error {
	if err := c.require(rolesAdmin, "RekeyWireGuardBridge"); err != nil {
		return err
	}
	var key string
	err := c.tx.QueryRowContext(ctx, `SELECT public_key FROM wireguard_bridges WHERE id = ? AND network_id = ?
		AND deleted_ms IS NULL`, o.GetId(), c.net.id).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("no bridge %s", o.GetId())
	} else if err != nil {
		return err
	}
	if key == "" {
		return reject("bridge %s has no keys yet", o.GetId())
	}
	return c.exec(ctx, `UPDATE wireguard_bridges SET rekey_ms = ? WHERE id = ?`, c.now, o.GetId())
}

// deleteWireGuardBridge removes a bridge (risk class critical). Its pool and the address of its identity stay blocked.
func (c *changeSet) deleteWireGuardBridge(ctx context.Context, o *raftv1.DeleteWireGuardBridge) error {
	if err := c.require(rolesAdmin, "DeleteWireGuardBridge"); err != nil {
		return err
	}
	var host int64
	err := c.tx.QueryRowContext(ctx, `SELECT host_number FROM wireguard_bridges WHERE id = ? AND network_id = ?
		AND deleted_ms IS NULL`, o.GetId(), c.net.id).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("no bridge %s", o.GetId())
	} else if err != nil {
		return err
	}
	certEnd := c.now + (pki.OperationalLifetime(pki.DefaultOutageBudget) + pki.ClockTolerance).Milliseconds()
	if err := c.exec(ctx, `UPDATE ip_allocations SET reuse_after_ms = ? WHERE network_id = ? AND host_number = ?
		AND device_id IS NULL AND node_id IS NULL`, certEnd, c.net.id, host); err != nil {
		return err
	}
	if err := c.dropBridgeFromOffers(ctx, o.GetId()); err != nil {
		return err
	}
	// The peers of the bridge end (plan 58 §6); the undo of the deletion does not bring them back.
	if err := c.endWireGuardPeers(ctx, `bridge_id = ?`, o.GetId()); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE wireguard_bridges SET deleted_ms = ?, pool_reuse_after_ms = ? WHERE id = ?`, c.now,
		max(certEnd, c.now+wireGuardPoolHold.Milliseconds()), o.GetId())
}

// wireGuardBridgeBefore returns a bridge as a PutWireGuardBridge (for the undo operations); nil when it does not exist
// or is deleted.
func wireGuardBridgeBefore(ctx context.Context, q Querier, id string) (*raftv1.PutWireGuardBridge, error) {
	o := &raftv1.PutWireGuardBridge{Id: id}
	var device, node sql.NullString
	err := q.QueryRowContext(ctx, `SELECT name, device_id, node_id, endpoint, dns_forward FROM wireguard_bridges
		WHERE id = ? AND deleted_ms IS NULL`, id).Scan(&o.Name, &device, &node, &o.Endpoint, &o.DnsForward)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	o.DeviceId, o.NodeId = device.String, node.String
	return o, err
}

// setWireGuardOffer sets or clears the offer of a profile or a group (risk class high; critical with inherit or
// without an approval).
func (c *changeSet) setWireGuardOffer(ctx context.Context, o *raftv1.SetWireGuardOffer) error {
	if err := c.require(rolesAdmin, "SetWireGuardOffer"); err != nil {
		return err
	}
	var target string
	switch o.GetTargetKind() {
	case "profile":
		target = `SELECT 1 FROM profiles WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`
	case "group":
		target = `SELECT 1 FROM groups WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`
	default:
		return reject("WireGuard offer: target kind %q (profile or group)", o.GetTargetKind())
	}
	if ok, err := c.exists(ctx, target, o.GetTargetId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("WireGuard offer: no %s %q", o.GetTargetKind(), o.GetTargetId())
	}
	if o.GetClear() {
		return c.exec(ctx, `DELETE FROM wireguard_offers WHERE network_id = ? AND target_kind = ? AND target_id = ?`,
			c.net.id, o.GetTargetKind(), o.GetTargetId())
	}
	switch {
	case o.GetGroups() != "none" && o.GetGroups() != "inherit":
		return reject("WireGuard offer: groups %q (none or inherit)", o.GetGroups())
	case o.GetApproval() != "admin" && o.GetApproval() != "none":
		return reject("WireGuard offer: approval %q (admin or none)", o.GetApproval())
	case len(o.GetBridgeIds()) == 0:
		return reject("WireGuard offer without a bridge")
	case len(o.GetBridgeIds()) > maxWireGuardPools:
		return reject("WireGuard offer: %d bridges", len(o.GetBridgeIds()))
	}
	bridges := slices.Clone(o.GetBridgeIds())
	slices.Sort(bridges)
	if len(slices.Compact(bridges)) != len(o.GetBridgeIds()) {
		return reject("WireGuard offer: a bridge twice")
	}
	for _, id := range bridges {
		if ok, err := c.exists(ctx, `SELECT 1 FROM wireguard_bridges WHERE id = ? AND network_id = ?
			AND deleted_ms IS NULL`, id, c.net.id); err != nil {
			return err
		} else if !ok {
			return reject("WireGuard offer: no bridge %q", id)
		}
	}
	return c.exec(ctx, `INSERT INTO wireguard_offers (network_id, target_kind, target_id, bridge_ids, groups, approval)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (network_id, target_kind, target_id) DO UPDATE SET
		bridge_ids = excluded.bridge_ids, groups = excluded.groups, approval = excluded.approval`,
		c.net.id, o.GetTargetKind(), o.GetTargetId(), strings.Join(bridges, "\n"), o.GetGroups(), o.GetApproval())
}

// dropBridgeFromOffers removes a deleted bridge from the offers; an offer without a bridge goes.
func (c *changeSet) dropBridgeFromOffers(ctx context.Context, bridgeID string) error {
	rows, err := c.tx.QueryContext(ctx, `SELECT target_kind, target_id, bridge_ids FROM wireguard_offers
		WHERE network_id = ?`, c.net.id)
	if err != nil {
		return err
	}
	type offer struct{ kind, id, bridges string }
	var offers []offer
	for rows.Next() {
		var f offer
		if err := rows.Scan(&f.kind, &f.id, &f.bridges); err != nil {
			rows.Close()
			return err
		}
		offers = append(offers, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range offers {
		list := splitLines(f.bridges)
		i := slices.Index(list, bridgeID)
		if i < 0 {
			continue
		}
		list = slices.Delete(list, i, i+1)
		q, args := `UPDATE wireguard_offers SET bridge_ids = ? WHERE network_id = ? AND target_kind = ? AND target_id = ?`,
			[]any{strings.Join(list, "\n"), c.net.id, f.kind, f.id}
		if len(list) == 0 {
			q, args = `DELETE FROM wireguard_offers WHERE network_id = ? AND target_kind = ? AND target_id = ?`,
				[]any{c.net.id, f.kind, f.id}
		}
		if err := c.exec(ctx, q, args...); err != nil {
			return err
		}
	}
	return nil
}

// wireGuardOfferBefore returns the offer of the target as a SetWireGuardOffer (clear when there is none).
func wireGuardOfferBefore(ctx context.Context, q Querier, kind, id string) (*raftv1.SetWireGuardOffer, error) {
	o := &raftv1.SetWireGuardOffer{TargetKind: kind, TargetId: id}
	var bridges string
	err := q.QueryRowContext(ctx, `SELECT bridge_ids, groups, approval FROM wireguard_offers WHERE target_kind = ?
		AND target_id = ?`, kind, id).Scan(&bridges, &o.Groups, &o.Approval)
	if errors.Is(err, sql.ErrNoRows) {
		o.Clear = true
		return o, nil
	}
	o.BridgeIds = splitLines(bridges)
	return o, err
}

// wireGuardQuarantine is the time in which the addresses of an ended peer are not given again (plan 58 §6): the
// destinations can have rules for the old peer until they get a new configuration.
const wireGuardQuarantine = 30 * 24 * time.Hour

// wireGuardPendingLife is the time in which a pending peer waits for an approver (as a pending device, plan 03).
const wireGuardPendingLife = 30 * 24 * time.Hour

// checkPeerKey checks a WireGuard public key (plan 58 §2): 32 bytes in standard base64, not zero, and not a key that a
// peer (also an ended one) or a bridge of the network had.
func (c *changeSet) checkPeerKey(ctx context.Context, key string) error {
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != key {
		return reject("WireGuard public key %q: 32 bytes in base64 (wg pubkey)", key)
	}
	if bytes.Equal(b, make([]byte, 32)) {
		return reject("WireGuard public key: all zero")
	}
	for _, q := range []string{`SELECT 1 FROM wireguard_peers WHERE network_id = ? AND public_key = ?`,
		`SELECT 1 FROM wireguard_bridges WHERE network_id = ? AND public_key = ?`} {
		if used, err := c.exists(ctx, q, c.net.id, key); err != nil {
			return err
		} else if used {
			return reject("the WireGuard public key is in use or was used before: make a new key")
		}
	}
	return nil
}

// wireGuardOfferFor returns the rights of the offers of the groups of a user for a bridge (plan 58 §2): ok when an
// offer has the bridge. The rights are a union, as the groups of a user: inherit when one offer gives it, no approval
// when one offer does not need it.
func (c *changeSet) wireGuardOfferFor(ctx context.Context, userID, bridgeID string) (groups, approval string,
	ok bool, err error) {
	rows, err := c.tx.QueryContext(ctx, `SELECT o.bridge_ids, o.groups, o.approval FROM wireguard_offers o
		JOIN user_groups ug ON ug.group_id = o.target_id JOIN groups g ON g.id = o.target_id AND g.deleted_ms IS NULL
		WHERE o.network_id = ? AND o.target_kind = 'group' AND ug.user_id = ?`, c.net.id, userID)
	if err != nil {
		return "", "", false, err
	}
	defer rows.Close()
	groups, approval = "none", "admin"
	for rows.Next() {
		var bridges, g, a string
		if err := rows.Scan(&bridges, &g, &a); err != nil {
			return "", "", false, err
		}
		if !slices.Contains(splitLines(bridges), bridgeID) {
			continue
		}
		ok = true
		if g == "inherit" {
			groups = "inherit"
		}
		if a == "none" {
			approval = "none"
		}
	}
	return groups, approval, ok, rows.Err()
}

// profileOfferGroups is the groups setting of the offer of a profile for a bridge; "none" without one.
func (c *changeSet) profileOfferGroups(ctx context.Context, profileID, bridgeID string) (string, error) {
	var bridges, groups string
	err := c.tx.QueryRowContext(ctx, `SELECT bridge_ids, groups FROM wireguard_offers WHERE network_id = ?
		AND target_kind = 'profile' AND target_id = ?`, c.net.id, profileID).Scan(&bridges, &groups)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !slices.Contains(splitLines(bridges), bridgeID)) {
		return "none", nil
	}
	return groups, err
}

// freePeerHost returns the host number of a new peer in the pools of a bridge: never used first (the lowest), else
// the one that ended the longest time ago, after the quarantine.
func (c *changeSet) freePeerHost(ctx context.Context, bridgeID string) (int, error) {
	rows, err := c.tx.QueryContext(ctx, `SELECT host, max(CASE WHEN state <> 'ended' AND end_ms > ?1 THEN ?2
			ELSE coalesce(ended_ms, end_ms) END)
		FROM wireguard_peers WHERE bridge_id = ?3 GROUP BY host`, c.now, int64(math.MaxInt64), bridgeID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	last := map[int]int64{} // the host and the end of its last peer
	for rows.Next() {
		var h int
		var end int64
		if err := rows.Scan(&h, &end); err != nil {
			return 0, err
		}
		last[h] = end
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	best, bestEnd := 0, int64(math.MaxInt64)
	for h := 2; h <= 254; h++ {
		end, used := last[h]
		if !used {
			return h, nil
		}
		if end+wireGuardQuarantine.Milliseconds() <= c.now && end < bestEnd {
			best, bestEnd = h, end
		}
	}
	if best == 0 {
		return 0, reject("the pool of the bridge is full (253 peers, with the quarantine of 30 days)")
	}
	return best, nil
}

// addWireGuardPeer adds a peer (risk class high). A user adds peers for themselves on a bridge of an offer, up to the
// quota; with the approval admin of the offer the peer is pending. An admin adds peers for each user or profile on
// each bridge; they are active at once.
func (c *changeSet) addWireGuardPeer(ctx context.Context, o *raftv1.AddWireGuardPeer) error {
	switch {
	case !ids.Valid(ids.WireGuardPeer, o.GetId()):
		return reject("peer ID %q invalid", o.GetId())
	case !validName(o.GetName()):
		return reject("peer name %q: a DNS label", o.GetName())
	case (o.GetOwnerUserId() == "") == (o.GetOwnerProfileId() == ""):
		return reject("peer %s: exactly one owner (a user or a profile)", o.GetName())
	}
	var lifetime, quota int64
	if err := c.tx.QueryRowContext(ctx, `SELECT wireguard_max_lifetime_ms, wireguard_peers_per_user FROM networks
		WHERE id = ?`, c.net.id).Scan(&lifetime, &quota); err != nil {
		return err
	}
	if lifetime == 0 {
		return reject("WireGuard peers are off in this network (magrathea admin wireguard gate)")
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM wireguard_bridges WHERE id = ? AND network_id = ? AND deleted_ms IS NULL`,
		o.GetBridgeId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("peer %s: no bridge %q", o.GetName(), o.GetBridgeId())
	}
	admin := c.require(rolesAdmin, "AddWireGuardPeer for another owner") == nil
	groups, approval := "none", "none"
	switch {
	case o.GetOwnerProfileId() != "":
		if err := c.require(rolesAdmin, "AddWireGuardPeer for a profile"); err != nil {
			return err
		}
		if err := c.mustExist(ctx, "profile", o.GetOwnerProfileId(),
			`SELECT 1 FROM profiles WHERE id = ? AND deleted_ms IS NULL`); err != nil {
			return err
		}
		g, err := c.profileOfferGroups(ctx, o.GetOwnerProfileId(), o.GetBridgeId())
		if err != nil {
			return err
		}
		groups = g
	default:
		if o.GetOwnerUserId() != c.author && !admin {
			return reject("peer %s: a user adds peers only for themselves", o.GetName())
		}
		if ok, err := c.exists(ctx, `SELECT 1 FROM users WHERE id = ? AND network_id = ? AND state <> 'disabled'`,
			o.GetOwnerUserId(), c.net.id); err != nil {
			return err
		} else if !ok {
			return reject("peer %s: no user %q (or disabled)", o.GetName(), o.GetOwnerUserId())
		}
		g, a, offered, err := c.wireGuardOfferFor(ctx, o.GetOwnerUserId(), o.GetBridgeId())
		if err != nil {
			return err
		}
		if !offered && !admin {
			return reject("peer %s: no WireGuard offer of your groups has this bridge", o.GetName())
		}
		if offered {
			groups = g
		}
		if !admin {
			approval = a
			var n int64
			if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM wireguard_peers WHERE owner_user_id = ?
				AND state <> 'ended' AND end_ms > ?`, o.GetOwnerUserId(), c.now).Scan(&n); err != nil {
				return err
			}
			if n >= quota {
				return reject("peer %s: the quota of %d peers for each user is reached", o.GetName(), quota)
			}
			// S-407 (SR-2026-12-18): the host numbers of the ended peers of the user stay in the quarantine; a user
			// holds at most the quota plus 3 of them on a bridge, so that one user can not fill its pool.
			if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM wireguard_peers WHERE owner_user_id = ?
				AND bridge_id = ? AND state = 'ended' AND ended_ms + ? > ?`, o.GetOwnerUserId(), o.GetBridgeId(),
				wireGuardQuarantine.Milliseconds(), c.now).Scan(&n); err != nil {
				return err
			}
			if n >= quota+wireGuardQuarantineExtra {
				return reject("peer %s: %d ended peers of the user on this bridge are in the quarantine of 30 days "+
					"(at most the quota plus %d)", o.GetName(), n, wireGuardQuarantineExtra)
			}
		}
	}
	if err := c.peerNameFree(ctx, o.GetName()); err != nil {
		return err
	}
	if err := c.checkPeerKey(ctx, o.GetPublicKey()); err != nil {
		return err
	}
	host, err := c.freePeerHost(ctx, o.GetBridgeId())
	if err != nil {
		return err
	}
	state, end := "active", c.now+lifetime
	if approval == "admin" {
		state, end = "pending", c.now+wireGuardPendingLife.Milliseconds()
	}
	var user, profile any
	if o.GetOwnerUserId() != "" {
		user = o.GetOwnerUserId()
	} else {
		profile = o.GetOwnerProfileId()
	}
	return c.exec(ctx, `INSERT INTO wireguard_peers (id, network_id, bridge_id, name, owner_user_id, owner_profile_id,
		groups, by_offer, public_key, key_by_frontend, host, state, created_ms, confirmed_ms, end_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, o.GetId(), c.net.id, o.GetBridgeId(), o.GetName(), user,
		profile, groups, !admin, o.GetPublicKey(), o.GetKeyByFrontend(), host, state, c.now, c.now, end)
}

// peerNameFree: the name of a peer is a device name of the zone (plan 58 §2).
func (c *changeSet) peerNameFree(ctx context.Context, name string) error {
	return c.deviceNameFree(ctx, name, "")
}

// peerOf returns the state of a peer that is not ended; the author must be its owner or an admin (or an approver
// for the approval, when approver is true).
func (c *changeSet) peerOf(ctx context.Context, id, what string, approver bool) (state string, err error) {
	var owner sql.NullString
	var end int64
	err = c.tx.QueryRowContext(ctx, `SELECT owner_user_id, state, end_ms FROM wireguard_peers WHERE id = ?
		AND network_id = ?`, id, c.net.id).Scan(&owner, &state, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return "", reject("no peer %q", id)
	} else if err != nil {
		return "", err
	}
	if !approver && (!owner.Valid || owner.String != c.author) {
		if err := c.require(rolesAdmin, what+" of a peer of another owner"); err != nil {
			return "", reject("%s: only the owner of the peer or an admin", what)
		}
	}
	if state == "ended" || end <= c.now {
		return "", reject("peer %s is ended", id)
	}
	return state, nil
}

// approveWireGuardPeer makes a pending peer active (an approver; question 498).
func (c *changeSet) approveWireGuardPeer(ctx context.Context, o *raftv1.ApproveWireGuardPeer) error {
	if err := c.require(rolesApprover, "ApproveWireGuardPeer"); err != nil {
		return reject("ApproveWireGuardPeer: only an approver or an admin")
	}
	state, err := c.peerOf(ctx, o.GetId(), "ApproveWireGuardPeer", true)
	if err != nil {
		return err
	}
	if state != "pending" {
		return reject("peer %s is %s, not pending", o.GetId(), state)
	}
	lifetime, err := c.wireGuardLifetime(ctx)
	if err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE wireguard_peers SET state = 'active', confirmed_ms = ?, end_ms = ? WHERE id = ?`, c.now,
		c.now+lifetime, o.GetId())
}

// wireGuardLifetime is the maximum lifetime of the gate; an error when the gate is off.
func (c *changeSet) wireGuardLifetime(ctx context.Context) (int64, error) {
	var ms int64
	if err := c.tx.QueryRowContext(ctx, `SELECT wireguard_max_lifetime_ms FROM networks WHERE id = ?`,
		c.net.id).Scan(&ms); err != nil {
		return 0, err
	}
	if ms == 0 {
		return 0, reject("WireGuard peers are off in this network (magrathea admin wireguard gate)")
	}
	return ms, nil
}

// renewWireGuardPeer extends an active peer (the confirmation of the owner; ADR-0059).
func (c *changeSet) renewWireGuardPeer(ctx context.Context, o *raftv1.RenewWireGuardPeer) error {
	state, err := c.peerOf(ctx, o.GetId(), "RenewWireGuardPeer", false)
	if err != nil {
		return err
	}
	if state != "active" {
		return reject("peer %s is %s: an approver approves it first", o.GetId(), state)
	}
	lifetime, err := c.wireGuardLifetime(ctx)
	if err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE wireguard_peers SET confirmed_ms = ?, end_ms = ? WHERE id = ?`, c.now, c.now+lifetime,
		o.GetId())
}

// rekeyWireGuardPeer gives a peer a new key (risk class high).
func (c *changeSet) rekeyWireGuardPeer(ctx context.Context, o *raftv1.RekeyWireGuardPeer) error {
	if _, err := c.peerOf(ctx, o.GetId(), "RekeyWireGuardPeer", false); err != nil {
		return err
	}
	if err := c.checkPeerKey(ctx, o.GetPublicKey()); err != nil {
		return err
	}
	return c.exec(ctx, `UPDATE wireguard_peers SET public_key = ?, key_by_frontend = ? WHERE id = ?`, o.GetPublicKey(),
		o.GetKeyByFrontend(), o.GetId())
}

// endWireGuardPeers ends the peers that are not ended and match the condition.
func (c *changeSet) endWireGuardPeers(ctx context.Context, cond string, args ...any) error {
	return c.exec(ctx, `UPDATE wireguard_peers SET state = 'ended', ended_ms = ? WHERE state <> 'ended' AND `+cond,
		append([]any{c.now}, args...)...)
}

// endExpiredPeers ends each peer after its end (plan 58 §6, S-406): its name is free again, and its address goes
// into the quarantine from its end.
func (c *changeSet) endExpiredPeers(ctx context.Context) error {
	return c.exec(ctx, `UPDATE wireguard_peers SET state = 'ended', ended_ms = end_ms WHERE network_id = ?
		AND state <> 'ended' AND end_ms <= ?`, c.net.id, c.now)
}

// revokeWireGuardPeer ends a peer (risk class low): the bridge removes it with the next configuration.
func (c *changeSet) revokeWireGuardPeer(ctx context.Context, o *raftv1.RevokeWireGuardPeer) error {
	if _, err := c.peerOf(ctx, o.GetId(), "RevokeWireGuardPeer", false); err != nil {
		return err
	}
	return c.endWireGuardPeers(ctx, `id = ?`, o.GetId())
}

// applyRecordWireGuardBridgeKeys is the node command RECORD_WIREGUARD_BRIDGE_KEYS (plan 58 §9): the keys of a bridge
// that its host signed: the device signing key of a device, or the API key of the server node (then the node also
// submits it). One compromised server node can not set the keys of the bridge of a device (A6). The newest statement
// wins; a key that a device, a node, a bridge or a peer has is refused.
func applyRecordWireGuardBridgeKeys(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecordWireGuardBridgeKeys{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordWireGuardBridgeKeys")
	}
	k := &signv1.WireGuardBridgeKeys{}
	if err := proto.Unmarshal(p.GetKeys().GetBody(), k); err != nil {
		return reject("malformed WireGuard bridge keys")
	}
	switch {
	case k.GetVersion() != 1 || k.GetNetworkId() != net.id:
		return reject("WireGuard bridge keys: version %d, network %q", k.GetVersion(), k.GetNetworkId())
	case len(k.GetNebulaPubkey()) != 32:
		return reject("WireGuard bridge keys: need an X25519 Nebula key")
	}
	if b, err := base64.StdEncoding.DecodeString(k.GetWireguardPubkey()); err != nil || len(b) != 32 ||
		base64.StdEncoding.EncodeToString(b) != k.GetWireguardPubkey() || bytes.Equal(b, make([]byte, 32)) {
		return reject("WireGuard bridge keys: the WireGuard public key: 32 bytes in base64")
	}
	var device, node sql.NullString
	var last int64
	err = a.tx.QueryRowContext(ctx, `SELECT device_id, node_id, keys_ms FROM wireguard_bridges WHERE id = ?
		AND network_id = ? AND deleted_ms IS NULL`, k.GetBridgeId(), net.id).Scan(&device, &node, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("WireGuard bridge keys: no bridge %q", k.GetBridgeId())
	} else if err != nil {
		return err
	}
	var key sign.PublicKey
	switch {
	case device.Valid && device.String == k.GetDeviceId():
		var raw []byte
		if err := a.tx.QueryRowContext(ctx, `SELECT signing_pubkey FROM devices WHERE id = ? AND state = 'active'`,
			device.String).Scan(&raw); errors.Is(err, sql.ErrNoRows) {
			return reject("WireGuard bridge keys: the host %s is not active", device.String)
		} else if err != nil {
			return err
		}
		key = sign.DeviceKey(raw)
	case node.Valid && node.String == k.GetDeviceId() && a.env.GetSigner() == node.String:
		var raw []byte
		if err := a.tx.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ?`, node.String).
			Scan(&raw); err != nil {
			return err
		}
		key = sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: raw}
	default:
		return reject("WireGuard bridge keys: %s is not the host of bridge %s", k.GetDeviceId(), k.GetBridgeId())
	}
	if err := sign.VerifyAll(sign.PurposeWireGuardBridge, p.GetKeys(), key); err != nil {
		return reject("WireGuard bridge keys: signature: %v", err)
	}
	now := max(a.env.GetSubmittedMs(), a.hwm)
	switch {
	case k.GetTimeMs() <= last:
		return reject("WireGuard bridge keys: older than the current keys")
	case abs(k.GetTimeMs()-now) > maxClockSkewMs:
		return reject("WireGuard bridge keys: the time is outside the permitted clock difference")
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM devices WHERE nebula_pubkey = ?1)
		+ (SELECT count(*) FROM nodes WHERE nebula_pubkey = ?1)
		+ (SELECT count(*) FROM wireguard_bridges WHERE nebula_pubkey = ?1 AND id <> ?3)
		+ (SELECT count(*) FROM wireguard_bridges WHERE public_key = ?2 AND id <> ?3)
		+ (SELECT count(*) FROM wireguard_peers WHERE public_key = ?2)`, k.GetNebulaPubkey(), k.GetWireguardPubkey(),
		k.GetBridgeId()).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("WireGuard bridge keys: a key is in use")
	}
	// New keys end a rekey; a new WireGuard key after the first one makes the configurations of the peers outdated.
	// S-415: the certificates of the identity from before the record of a new Nebula key go into the blocklist. The
	// time has whole seconds (as NotBefore), at least one second after the record of the key before.
	keyMs := (now/1000 + 1) * 1000
	_, err = a.tx.ExecContext(ctx, `UPDATE wireguard_bridges SET nebula_pubkey = ?1, public_key = ?2, keys_ms = ?3,
		rekey_ms = 0, key_changed_ms = CASE WHEN public_key NOT IN ('', ?2) THEN ?4 ELSE key_changed_ms END,
		nebula_key_ms = CASE WHEN nebula_pubkey IS ?1 THEN nebula_key_ms ELSE max(?6, nebula_key_ms + 1000) END
		WHERE id = ?5`, k.GetNebulaPubkey(), k.GetWireguardPubkey(), k.GetTimeMs(), now, k.GetBridgeId(), keyMs)
	return err
}

// wireGuardQuarantineExtra is the number of ended peers in the quarantine that a user without a role holds on a
// bridge above the quota (S-407).
const wireGuardQuarantineExtra = 3

// maxPeersPerBridge is the size of the pool of a bridge: the hosts 2 to 254.
const maxPeersPerBridge = 253

// applyReportPeerContact is the node command REPORT_PEER_CONTACT (plan 58 §6): the last handshakes of the peers of a
// bridge, as its host reported them (the node checked the host; a bridge on a node reports through its own node).
// Only peers of the bridge, only times that are not after the entry; a newer time replaces an older one. With the
// view of the connected devices off, the state keeps only the day (for the idle limit, not for a view).
func applyReportPeerContact(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.ReportPeerContact{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ReportPeerContact")
	}
	if n := len(p.GetContacts()); n == 0 || n > maxPeersPerBridge {
		return reject("%d contacts in the report (1 to %d)", n, maxPeersPerBridge)
	}
	var node sql.NullString
	err = a.tx.QueryRowContext(ctx, `SELECT node_id FROM wireguard_bridges WHERE id = ? AND network_id = ?
		AND deleted_ms IS NULL`, p.GetBridgeId(), net.id).Scan(&node)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("peer contacts: no bridge %q", p.GetBridgeId())
	} else if err != nil {
		return err
	}
	if node.Valid && node.String != a.env.GetSigner() {
		return reject("peer contacts: only the node %s reports its bridge", node.String)
	}
	on, err := PresenceOn(ctx, a.tx, net.id)
	if err != nil {
		return err
	}
	const day = int64(24 * time.Hour / time.Millisecond)
	for i, c := range p.GetContacts() {
		ms := c.GetSeenMs()
		if ms <= 0 {
			return reject("contact %d: the time %d", i, ms)
		}
		if sub := a.env.GetSubmittedMs(); sub > 0 && ms > sub+timeToleranceMs {
			return reject("contact %d: the time %d is after the time of the entry", i, ms)
		}
		if !on {
			ms = ms / day * day
		}
		res, err := a.tx.ExecContext(ctx, `UPDATE wireguard_peers SET seen_ms = max(seen_ms, ?) WHERE id = ?
			AND bridge_id = ? AND network_id = ?`, ms, c.GetPeerId(), p.GetBridgeId(), net.id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return reject("contact %d: %q is not a peer of bridge %s", i, c.GetPeerId(), p.GetBridgeId())
		}
	}
	return nil
}

// bridgeLoss warns about each bridge that the change takes out of the model while the bridge stays in the state:
// its host does not satisfy the rule for a bridge host now (S-413), and its peers lose the overlay.
func bridgeLoss(ctx context.Context, q querier, networkID string, before, after *policy.Model) ([]string, error) {
	var out []string
	for _, b := range before.Bridges {
		if slices.ContainsFunc(after.Bridges, func(a policy.Bridge) bool { return a.Name == b.Name }) {
			continue
		}
		var n int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM wireguard_bridges WHERE network_id = ? AND name = ?
			AND deleted_ms IS NULL`, networkID, b.Name).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			out = append(out, "WireGuard bridge "+b.Name+" stops: its host is not an active service device, a device "+
				"of an owner or an admin, or an active server node now; its peers lose the overlay")
		}
	}
	return out, nil
}
