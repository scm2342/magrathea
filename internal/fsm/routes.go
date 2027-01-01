package fsm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/identity"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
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
	// The addresses of the WireGuard peers are not a site network (plan 58 §2, question 496: else a gateway could send
	// as a peer).
	wg, err := c.wireGuardRanges(ctx)
	if err != nil {
		return err
	}
	for _, p := range cidrs {
		if w := wg.overlaps(p); w.IsValid() {
			return reject("network %s overlaps the WireGuard range %s", p, w)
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
		host := g.GetDeviceId() + g.GetNodeId()
		switch {
		case (g.GetDeviceId() == "") == (g.GetNodeId() == ""):
			return reject("gateway: exactly one of a device and a server node")
		case seen[host]:
			return reject("gateway %s twice", host)
		case g.GetWeight() < 1 || g.GetWeight() > maxRouteWeight:
			return reject("gateway %s: weight %d (1 to %d)", host, g.GetWeight(), maxRouteWeight)
		}
		seen[host] = true
		if g.GetNodeId() != "" { // plan 27, ADR-0038
			if err := c.nodeRoutingHost(ctx, g.GetNodeId()); err != nil {
				return err
			}
			continue
		}
		ok, err := c.exists(ctx, `SELECT 1 FROM devices WHERE id = ? AND network_id = ? AND state <> 'revoked'`,
			g.GetDeviceId(), c.net.id)
		if err != nil {
			return err
		}
		if !ok {
			return reject("gateway %s: no device that is not revoked", g.GetDeviceId())
		}
		// ADR-0105 item 2: a new gateway is not in the scope of a gatekeeper (a gateway of the route before stays).
		if had, err := c.exists(ctx, `SELECT 1 FROM route_gateways WHERE route_id = ? AND device_id = ?`, o.GetId(),
			g.GetDeviceId()); err != nil {
			return err
		} else if !had {
			if err := c.refuseInScope(ctx, "gateway", g.GetDeviceId()); err != nil {
				return err
			}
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
	if err := c.exec(ctx, `DELETE FROM route_node_gateways WHERE route_id = ?`, o.GetId()); err != nil {
		return err
	}
	for _, g := range o.GetGateways() {
		if g.GetNodeId() != "" {
			if err := c.exec(ctx, `INSERT INTO route_node_gateways VALUES (?, ?, ?)`, o.GetId(), g.GetNodeId(), g.GetWeight()); err != nil {
				return err
			}
			continue
		}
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
	rows, err := q.QueryContext(ctx, `SELECT device_id, '', weight FROM route_gateways WHERE route_id = ?
		UNION ALL SELECT '', node_id, weight FROM route_node_gateways WHERE route_id = ? ORDER BY 1, 2`, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		g := &raftv1.RouteGateway{}
		if err := rows.Scan(&g.DeviceId, &g.NodeId, &g.Weight); err != nil {
			return nil, err
		}
		r.Gateways = append(r.Gateways, g)
	}
	return r, rows.Err()
}

// routeWarnings returns the notes of the review on routes and exit nodes (plans/24, question 102), from the state
// after the operations: the hosts of a site act with the groups of its gateway; on a device of a user, the user
// controls the block and the forwarding; required is a compliance setting.
func (c *changeSet) routeWarnings(ctx context.Context, ops []*raftv1.Operation) ([]string, error) {
	type device struct{ name, login, groups string }
	load := func(id string) (*device, error) {
		var d device
		var user, profile string
		err := c.tx.QueryRowContext(ctx, `SELECT d.name, coalesce(u.login, ''), coalesce(d.owner_user_id, ''),
				coalesce(d.owner_profile_id, '') FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id WHERE d.id = ?`, id).
			Scan(&d.name, &d.login, &user, &profile)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		removed, err := fixes0332(ctx, c.apply)
		if err != nil {
			return nil, err
		}
		groups, err := statemodel.Groups(ctx, c.tx, id, profile, user, d.login, removed)
		if err != nil {
			return nil, err
		}
		d.groups = strings.Join(statemodel.WithoutEpochGroups(groups), ", ")
		return &d, nil
	}
	var out []string
	for _, op := range ops {
		switch v := op.GetOp().(type) {
		case *raftv1.Operation_PutRoute:
			r := v.PutRoute
			nets := strings.Join(r.GetCidrs(), ", ")
			for _, g := range r.GetGateways() {
				if g.GetNodeId() != "" { // plan 27, ADR-0038
					out = append(out, fmt.Sprintf("route %s: the server node %s (a CA host) forwards the traffic of %s, with NAT "+
						"and firewall rules on the host of its CA key (ADR-0038)", r.GetName(), c.nodeName(ctx, g.GetNodeId()), nets))
					continue
				}
				d, err := load(g.GetDeviceId())
				if err != nil {
					return nil, err
				}
				if d == nil {
					continue
				}
				if r.GetSiteConnections() {
					out = append(out, fmt.Sprintf("route %s: new connections from %s into the overlay pass the gateway %s: "+
						"the hosts of the site act with its groups (%s)", r.GetName(), nets, d.name, d.groups))
				}
				if d.login != "" {
					out = append(out, fmt.Sprintf("route %s: the gateway %s is a device of the user %s: the user controls the "+
						"block of new connections from the site; the hosts of %s can act with its groups (%s)", r.GetName(),
						d.name, d.login, nets, d.groups))
				}
			}
		case *raftv1.Operation_SetAuthMethods:
			out = append(out, "authentication methods: "+strings.Join(v.SetAuthMethods.GetMethods(), ", ")+
				"; a method that is turned off loses the credentials of all users (plans/13)")
		case *raftv1.Operation_SetRoot:
			out = append(out, "a new offline root: from now on, only the new root confirms the server nodes and "+
				"approves a break-glass (ADR-0044); keep the new key offline")
		case *raftv1.Operation_EnableDeviceFeature:
			out = append(out, "the device feature "+v.EnableDeviceFeature.GetFeature()+" is enabled at once, without "+
				"the quota and the grace period: the devices without it get no new certificate and drop out "+
				"(magrathea admin feature list shows them; question 174)")
		case *raftv1.Operation_PutIdp:
			o := v.PutIdp
			out = append(out, "the IdP "+o.GetName()+" ("+o.GetIssuer()+"): its linked accounts can log in as their "+
				"users; the credential nodes trust the keys of the issuer (plan 32)")
			if o.GetInsecureHttp() {
				out = append(out, "the IdP "+o.GetName()+" uses plain HTTP: an attacker on the path can log in as each "+
					"linked user; only for tests")
			}
			for _, cl := range o.GetClients() {
				if cl.GetAuth() == "none" && cl.GetKind() == "web" {
					out = append(out, "the web client of the IdP "+o.GetName()+" is public (no secret)")
				}
			}
		case *raftv1.Operation_SetIdentityRules:
			out = append(out, "the identity rules act at each login and on future users too: who is denied, the groups, "+
				"and the mode and the profile of a new device (plan 32 §7.4)")
			if r, err := identity.Parse(v.SetIdentityRules.GetText()); err == nil {
				for _, g := range r.Grant {
					if g.From != "" && !strings.Contains(g.From, ".filter(") {
						out = append(out, fmt.Sprintf("identity rules, line %d: groups from a claim without a filter: the "+
							"state keeps each group of each user (data minimization, plan 32 §7.5)", g.Line))
					}
				}
			}
		case *raftv1.Operation_SetUserIdp:
			if o := v.SetUserIdp; o.GetIdpId() != "" {
				idp, login := o.GetIdpId(), o.GetUserId()
				_ = c.tx.QueryRowContext(ctx, `SELECT name FROM idps WHERE id = ?`, idp).Scan(&idp)
				_ = c.tx.QueryRowContext(ctx, `SELECT login FROM users WHERE id = ?`, login).Scan(&login)
				out = append(out, fmt.Sprintf("the account %q of the IdP %s can log in as the user %s, with the roles of "+
					"the user", o.GetIdpKey(), idp, login))
			}
		case *raftv1.Operation_SetBackupRecipients:
			out = append(out, "the backups of the state are encrypted to these recipients: each holder of a recipient key "+
				"can read the whole state (the users, the credentials, the policy); keep the keys offline (ADR-0046)")
		case *raftv1.Operation_RequestNodeKeys:
			out = append(out, "the server node "+v.RequestNodeKeys.GetNodeId()+" makes new keys and proposes them; "+
				"with an offline root, sign them afterwards (magrathea admin node rotate-keys again)")
		case *raftv1.Operation_ApproveNodeKeys:
			out = append(out, "the offline root signs the new keys of the server node "+v.ApproveNodeKeys.GetNodeId())
		case *raftv1.Operation_ApproveCaRotation:
			out = append(out, "the offline root signs the new CA of the server node "+v.ApproveCaRotation.GetNodeId()+
				": the devices get it in their CA bundle, and the node signs with it after the overlap (ADR-0047)")
		case *raftv1.Operation_SetAuditRetention:
			if d := v.SetAuditRetention.GetRetentionMs() / (24 * 3600 * 1000); d < 365 {
				out = append(out, fmt.Sprintf("the audit log keeps the events for %d days only; the older events are "+
					"deleted on all server nodes", d))
			}
		case *raftv1.Operation_SetNodeEndpoints:
			o := v.SetNodeEndpoints
			out = append(out, fmt.Sprintf("the server node %s gets the endpoints %s (API %s); the old ones stay in the "+
				"configuration of the hosts for %s: keep the node reachable at them until then", o.GetNodeId(),
				strings.Join(o.GetEndpoints(), " "), strings.Join(o.GetApiEndpoints(), " "),
				time.Duration(o.GetOverlapMs())*time.Millisecond))
		case *raftv1.Operation_SetConfigAgreement:
			if v.SetConfigAgreement.GetEnabled() {
				out = append(out, "the devices apply a new configuration only when a second server node gives the same one")
			} else {
				out = append(out, "the devices apply the configuration of one server node without a second one: one "+
					"compromised node can change the firewall of its devices (ADR-0043)")
			}
		case *raftv1.Operation_SetEntitlements:
			if v.SetEntitlements.GetRequired() {
				out = append(out, "the signers issue a certificate only with an entitlement that a majority of the voters "+
					"signed: one compromised server node can not mint certificates (ADR-0052; it needs 2 or more voters)")
			} else {
				out = append(out, "the signers issue each certificate that their server asks for: one compromised server "+
					"node can mint a certificate for each device, address and group (ADR-0052)")
			}
		case *raftv1.Operation_SetCredentialNodes:
			var names []string
			for _, id := range v.SetCredentialNodes.GetNodeIds() {
				names = append(names, c.nodeName(ctx, id))
			}
			out = append(out, fmt.Sprintf("the credential nodes are %s: only they have the credential key, check the "+
				"logins and talk to the edge; the voters sign the list in the manifest (ADR-0058)", strings.Join(names, " ")))
		case *raftv1.Operation_SetStepUpEachChange:
			if v.SetStepUpEachChange.GetEnabled() {
				out = append(out, "each change set needs a step-up for it (the password and TOTP, or a passkey); "+
					"a program with the session file can not change the network alone")
			} else {
				out = append(out, "a low change set needs no step-up again (the session is the authority of the user)")
			}
		case *raftv1.Operation_SetStepUpCritical:
			switch v.SetStepUpCritical.GetPolicy() {
			case StepUpWebAuthn:
				out = append(out, "critical changes need a step-up with a passkey; each owner and admin needs a passkey")
			case StepUpWebAuthnHigh:
				out = append(out, "high and critical changes need a passkey in the approval; each owner and admin needs a passkey")
			default:
				out = append(out, "critical changes accept a step-up with the password and TOTP again")
			}
		case *raftv1.Operation_SetNodeRouting:
			if v.SetNodeRouting.GetEnabled() {
				out = append(out, "server nodes can be gateways and exit nodes: they forward the traffic of other hosts on "+
					"the hosts of the CA keys (ADR-0038)")
			}
		case *raftv1.Operation_PutExitNode:
			if id := v.PutExitNode.GetNodeId(); id != "" {
				out = append(out, fmt.Sprintf("exit node %s: the server node %s (a CA host) forwards the internet traffic of "+
					"other hosts (ADR-0038)", v.PutExitNode.GetName(), c.nodeName(ctx, id)))
				continue
			}
			d, err := load(v.PutExitNode.GetDeviceId())
			if err != nil {
				return nil, err
			}
			if d != nil && d.login != "" {
				out = append(out, fmt.Sprintf("exit node %s: the device %s of the user %s forwards the traffic; the user "+
					"controls the forwarding and the block of its private networks", v.PutExitNode.GetName(), d.name, d.login))
			}
		case *raftv1.Operation_SetExitOffer:
			if v.SetExitOffer.GetMode() == "required" {
				out = append(out, "exit mode required: a compliance setting, not a security control (the user controls the device)")
			}
		}
	}
	if setsTable(ops) { // plan 50 §4: a lowering waits; the notice of the review
		low, until, cs, err := PendingLowering(ctx, c.tx, c.net.id)
		if err != nil {
			return nil, err
		}
		if low != nil && cs == c.id {
			cur, err := ApprovalTable(ctx, c.tx, c.net.id)
			if err != nil {
				return nil, err
			}
			out = append(out, fmt.Sprintf("a lowering of the approval requirements (weaker: %s): it applies at %s (the "+
				"time of the voters); until then each owner or admin can cancel it alone (magrathea admin approval "+
				"cancel)", strings.Join(weakerParts(cur, low), "; "), time.UnixMilli(until).UTC().Format(time.RFC3339)))
		}
	}
	return out, nil
}

// nodeName is the name of a server node for the review (the ID when it has none).
func (c *changeSet) nodeName(ctx context.Context, id string) string {
	var name string
	if err := c.tx.QueryRowContext(ctx, `SELECT name FROM nodes WHERE id = ?`, id).Scan(&name); err != nil {
		return id
	}
	return name
}
