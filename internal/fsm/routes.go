package fsm

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// Limits of a route (plans/24).
const (
	maxRouteCIDRs    = 16
	maxRouteGateways = 8
	maxRouteWeight   = 100
)

// notRoutable are the networks that a route can not contain: a site network is unicast (plans/24). The default
// route is an exit node (0.7b), not a route.
var notRoutable = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("::/128"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// ParseRouteCIDRs checks and sorts the networks of a route: 1 to 16, each in canonical form, unicast, without
// overlaps among them.
func ParseRouteCIDRs(cidrs []string) ([]netip.Prefix, error) {
	if len(cidrs) == 0 || len(cidrs) > maxRouteCIDRs {
		return nil, reject("%d networks in the route (1 to %d)", len(cidrs), maxRouteCIDRs)
	}
	var out []netip.Prefix
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil:
			return nil, reject("network %q is not a CIDR", s)
		case p != p.Masked():
			return nil, reject("network %q: host bits are set (use %s)", s, p.Masked())
		case p.Bits() == 0:
			return nil, reject("network %s: the default route is an exit node, not a route", s)
		case p.Addr().Is4In6():
			return nil, reject("network %s: an IPv4-mapped IPv6 network", s)
		}
		for _, n := range notRoutable {
			if n.Overlaps(p) {
				return nil, reject("network %s overlaps %s (not a unicast site network)", s, n)
			}
		}
		for _, o := range out {
			if o.Overlaps(p) {
				return nil, reject("networks %s and %s overlap", o, p)
			}
		}
		out = append(out, p)
	}
	slices.SortFunc(out, comparePrefix)
	return out, nil
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, "\n")
}

// putRoute adds or changes a route (plans/24, ADR-0016).
func (c *changeSet) putRoute(ctx context.Context, o *raftv1.PutRoute) error {
	if err := c.require(rolesAdmin, "PutRoute"); err != nil {
		return err
	}
	switch {
	case !ids.Valid(ids.Route, o.GetId()):
		return reject("route ID %q invalid", o.GetId())
	case !validName(o.GetName()):
		return reject("route name %q: a DNS label", o.GetName())
	case len(o.GetGateways()) > maxRouteGateways:
		return reject("%d gateways (at most %d)", len(o.GetGateways()), maxRouteGateways)
	}
	cidrs, err := ParseRouteCIDRs(o.GetCidrs())
	if err != nil {
		return err
	}
	// The overlay networks are not a site network.
	for _, s := range []string{c.net.cidr4, c.net.cidr6} {
		ov, err := netip.ParsePrefix(s)
		if err != nil {
			return err
		}
		for _, p := range cidrs {
			if ov.Overlaps(p) {
				return reject("network %s overlaps the overlay network %s", p, ov)
			}
		}
	}
	// No overlap with the networks of the other routes: a destination has one route.
	rows, err := c.tx.QueryContext(ctx, `SELECT name, cidrs FROM routes WHERE network_id = ? AND id <> ? ORDER BY name`,
		c.net.id, o.GetId())
	if err != nil {
		return err
	}
	type other struct{ name, cidrs string }
	var others []other
	for rows.Next() {
		var r other
		if err := rows.Scan(&r.name, &r.cidrs); err != nil {
			rows.Close()
			return err
		}
		others = append(others, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range others {
		if r.name == o.GetName() {
			return reject("a route %q exists", r.name)
		}
		for _, s := range strings.Split(r.cidrs, "\n") {
			q, err := netip.ParsePrefix(s)
			if err != nil {
				return err
			}
			for _, p := range cidrs {
				if q.Overlaps(p) {
					return reject("network %s overlaps %s of the route %s", p, q, r.name)
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, g := range o.GetGateways() {
		switch {
		case seen[g.GetDeviceId()]:
			return reject("gateway %s twice", g.GetDeviceId())
		case g.GetWeight() < 1 || g.GetWeight() > maxRouteWeight:
			return reject("gateway %s: weight %d (1 to %d)", g.GetDeviceId(), g.GetWeight(), maxRouteWeight)
		}
		seen[g.GetDeviceId()] = true
		ok, err := c.exists(ctx, `SELECT 1 FROM devices WHERE id = ? AND network_id = ? AND state <> 'revoked'`,
			g.GetDeviceId(), c.net.id)
		if err != nil {
			return err
		}
		if !ok {
			return reject("gateway %s: no device that is not revoked", g.GetDeviceId())
		}
	}
	if err := c.exec(ctx, `INSERT INTO routes (id, network_id, name, cidrs, routed, site_connections, created_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, cidrs = excluded.cidrs, routed = excluded.routed,
			site_connections = excluded.site_connections`, o.GetId(), c.net.id, o.GetName(), joinPrefixes(cidrs),
		o.GetRouted(), o.GetSiteConnections(), c.now); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM route_gateways WHERE route_id = ?`, o.GetId()); err != nil {
		return err
	}
	for _, g := range o.GetGateways() {
		if err := c.exec(ctx, `INSERT INTO route_gateways VALUES (?, ?, ?)`, o.GetId(), g.GetDeviceId(), g.GetWeight()); err != nil {
			return err
		}
	}
	return nil
}

func (c *changeSet) deleteRoute(ctx context.Context, o *raftv1.DeleteRoute) error {
	if err := c.require(rolesAdmin, "DeleteRoute"); err != nil {
		return err
	}
	if ok, err := c.exists(ctx, `SELECT 1 FROM routes WHERE id = ? AND network_id = ?`, o.GetId(), c.net.id); err != nil {
		return err
	} else if !ok {
		return reject("no route %q", o.GetId())
	}
	return c.exec(ctx, `DELETE FROM routes WHERE id = ?`, o.GetId())
}

// routeBefore returns the route with the ID as a PutRoute, or nil (for the undo operations).
func routeBefore(ctx context.Context, q Querier, id string) (*raftv1.PutRoute, error) {
	r := &raftv1.PutRoute{Id: id}
	var cidrs string
	err := q.QueryRowContext(ctx, `SELECT name, cidrs, routed, site_connections FROM routes WHERE id = ?`, id).
		Scan(&r.Name, &cidrs, &r.Routed, &r.SiteConnections)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Cidrs = strings.Split(cidrs, "\n")
	rows, err := q.QueryContext(ctx, `SELECT device_id, weight FROM route_gateways WHERE route_id = ? ORDER BY device_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		g := &raftv1.RouteGateway{}
		if err := rows.Scan(&g.DeviceId, &g.Weight); err != nil {
			return nil, err
		}
		r.Gateways = append(r.Gateways, g)
	}
	return r, rows.Err()
}
