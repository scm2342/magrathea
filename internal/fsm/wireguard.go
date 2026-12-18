package fsm

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/policy"
)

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
