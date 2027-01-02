package fsm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"google.golang.org/protobuf/proto"
)

// ExportDocument is the network document of the state for the object types types (empty: all; plan 43 §3.2). It reads
// only the state, so each node gives the same document at the same index; the state machine uses it for the check of
// §8.3. Objects are named, never by ID; a value that is the default of its operation is left out.
func ExportDocument(ctx context.Context, q querier, types []string) (*netdoc.Document, error) {
	all := len(types) == 0
	if all {
		types = netdoc.Types
	}
	for _, t := range types {
		if !slices.Contains(netdoc.Types, t) {
			return nil, fmt.Errorf("export: unknown object type %q", t)
		}
	}
	e := &exporter{q: q}
	if err := q.QueryRowContext(ctx, `SELECT id, name FROM networks`).Scan(&e.net, &e.name); err != nil {
		return nil, fmt.Errorf("export: the network: %w", err)
	}
	if err := e.loadNames(ctx); err != nil {
		return nil, err
	}
	d := &netdoc.Document{Version: netdoc.Version, Network: e.name}
	for _, t := range types {
		var err error
		switch t {
		case netdoc.TypePolicy:
			var s string
			err = q.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, e.net).Scan(&s)
			if errors.Is(err, sql.ErrNoRows) {
				s, err = "", nil
			}
			d.Policy = &s
		case netdoc.TypeIdentityRules:
			var s string
			err = q.QueryRowContext(ctx, `SELECT identity_rules FROM networks WHERE id = ?`, e.net).Scan(&s)
			d.IdentityRules = &s
		case netdoc.TypeGroups:
			d.Groups, err = e.groups(ctx)
		case netdoc.TypeMemberships:
			d.Memberships, err = e.memberships(ctx)
		case netdoc.TypeProfiles:
			d.Profiles, err = e.profiles(ctx)
		case netdoc.TypeDNS:
			d.DNS, err = e.dns(ctx)
		case netdoc.TypeRoutes:
			d.Routes, err = e.routes(ctx)
		case netdoc.TypeExits:
			d.Exits, err = e.exits(ctx)
		case netdoc.TypeSettings:
			d.Settings, err = e.settings(ctx)
		case netdoc.TypeNodes:
			d.Nodes, err = e.nodes(ctx)
		case netdoc.TypeIdps:
			d.Idps, err = e.idps(ctx)
		case netdoc.TypeOptions:
			d.Options, err = e.options(ctx)
		case netdoc.TypeK8sClusters:
			d.K8sClusters, err = e.k8sClusters(ctx)
			// The export of all types has the clusters only when there is one: a network without a cluster gives
			// the document of a release without them (a node of an older release can apply it).
			if all && len(d.K8sClusters) == 0 {
				d.K8sClusters = nil
			}
		case netdoc.TypeWorkloads:
			d.Workloads, err = e.workloads(ctx)
			// As the clusters: the export of all types has the classes only when there is one.
			if all && len(d.Workloads) == 0 {
				d.Workloads = nil
			}
		case netdoc.TypeWireGuard:
			d.WireGuard, err = e.wireGuard(ctx)
			// As the clusters: the export of all types has the type only when the network uses it.
			if all && d.WireGuard != nil && d.WireGuard.Ranges == nil && d.WireGuard.MaxLifetime == 0 &&
				len(d.WireGuard.Bridges) == 0 && len(d.WireGuard.Offers) == 0 {
				d.WireGuard = nil
			}
		case netdoc.TypeServices:
			d.Services, err = e.services(ctx)
			// As the clusters: the export of all types has the type only when the network uses it.
			if all && d.Services != nil && d.Services.Gate == "" && len(d.Services.Services) == 0 &&
				len(d.Services.Offers) == 0 {
				d.Services = nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("export %s: %w", t, err)
		}
	}
	return d, nil
}

// exporter reads the state of one network; the maps give the names of the IDs.
type exporter struct {
	q                                             querier
	net, name                                     string
	groupN, profileN, deviceN, nodeN, idpN, exitN map[string]string // ID → name
}

func (e *exporter) loadNames(ctx context.Context) error {
	var err error
	for _, m := range []struct {
		dst   *map[string]string
		query string
	}{
		{&e.groupN, `SELECT id, name FROM groups WHERE network_id = ? AND deleted_ms IS NULL`},
		{&e.profileN, `SELECT id, name FROM profiles WHERE network_id = ? AND deleted_ms IS NULL`},
		{&e.deviceN, `SELECT id, name FROM devices WHERE network_id = ?`},
		{&e.nodeN, `SELECT id, name FROM nodes WHERE network_id = ?`},
		{&e.idpN, `SELECT id, name FROM idps WHERE network_id = ?`},
		{&e.exitN, `SELECT id, name FROM exit_nodes WHERE network_id = ?`},
	} {
		if *m.dst, err = e.pairs(ctx, m.query); err != nil {
			return err
		}
	}
	return nil
}

func (e *exporter) pairs(ctx context.Context, query string) (map[string]string, error) {
	rows, err := e.q.QueryContext(ctx, query, e.net)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// each runs query for the network and calls f for each row.
func (e *exporter) each(ctx context.Context, query string, f func(*sql.Rows) error) error {
	rows, err := e.q.QueryContext(ctx, query, e.net)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := f(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// k8sClusters are the Kubernetes clusters (as PutK8sCluster; the groups and the profile by name).
func (e *exporter) k8sClusters(ctx context.Context) (map[string]netdoc.K8sCluster, error) {
	clusters, err := column(ctx, e.q, `SELECT id FROM k8s_clusters WHERE network_id = ? ORDER BY id`, e.net)
	if err != nil {
		return nil, err
	}
	out := map[string]netdoc.K8sCluster{}
	for _, id := range clusters {
		k, err := K8sClusterOf(ctx, e.q, id)
		if err != nil {
			return nil, err
		}
		x := netdoc.K8sCluster{Issuer: k.GetIssuer(), JWKS: string(k.GetJwks()), Audience: k.GetAudience(),
			Operator: k.GetOperator(), ProxyNamespace: k.GetProxyNamespace(), NameTemplate: k.GetNameTemplate(),
			MaxServices: k.GetMaxServices(), Publish: k.GetPublish(), ProxyKeys: k.GetProxyKeys(), ZoneNames: k.GetZoneNames(),
			GatewayAPI: k.GetGatewayApi(), MaxNames: k.GetMaxNames(), FreeLabels: k.GetFreeLabels()}
		if x.Profile, err = name(e.profileN, k.GetProfileId(), "profile"); err != nil {
			return nil, err
		}
		for _, ns := range k.GetNamespaces() {
			if x.Namespaces == nil {
				x.Namespaces = map[string]netdoc.K8sNamespace{}
			}
			v := netdoc.K8sNamespace{ShortNames: ns.GetShortNames(), Kind: ns.GetKind(), ZoneNames: ns.GetZoneNames(),
				Wildcards: ns.GetWildcards(), Identity: ns.GetIdentity(), IdentityStrict: ns.GetIdentityStrict()}
			for _, g := range ns.GetGroupIds() {
				gn, err := name(e.groupN, g, "group")
				if err != nil {
					return nil, err
				}
				v.Groups = append(v.Groups, gn)
			}
			x.Namespaces[ns.GetNamespace()] = v
		}
		out[k.GetName()] = x
	}
	return out, nil
}

// workloads are the workload classes (plan 73 §12): the profile and the cluster by name; the tokens are not in the
// document (as the join tokens).
func (e *exporter) workloads(ctx context.Context) (map[string]netdoc.WorkloadClass, error) {
	classes, err := column(ctx, e.q, `SELECT id FROM workload_classes WHERE network_id = ? ORDER BY id`, e.net)
	if err != nil {
		return nil, err
	}
	clusters, err := e.pairs(ctx, `SELECT id, name FROM k8s_clusters WHERE network_id = ?`)
	if err != nil {
		return nil, err
	}
	out := map[string]netdoc.WorkloadClass{}
	for _, id := range classes {
		w, err := WorkloadClassOf(ctx, e.q, id)
		if err != nil {
			return nil, err
		}
		x := netdoc.WorkloadClass{MaxInstances: w.GetMaxInstances(), TokenLifetime: netdoc.Duration(w.GetTokenLifetimeMs()),
			Identity: w.GetIdentity(), IdentityStrict: w.GetIdentityStrict()}
		if x.Profile, err = name(e.profileN, w.GetProfileId(), "profile"); err != nil {
			return nil, err
		}
		if c := w.GetK8SClusterId(); c != "" {
			k := &netdoc.WorkloadK8s{Namespace: w.GetK8SNamespace(), ServiceAccount: w.GetK8SServiceAccount(),
				ServiceAccountUID: w.GetK8SServiceAccountUid()}
			if k.Cluster, err = name(clusters, c, "Kubernetes cluster"); err != nil {
				return nil, err
			}
			x.Kubernetes = k
		}
		out[w.GetName()] = x
	}
	return out, nil
}

// name is the name of an ID; a missing name is an error (the state refers to a removed object).
func name(m map[string]string, id, what string) (string, error) {
	n, ok := m[id]
	if !ok {
		return "", fmt.Errorf("no %s with the ID %s", what, id)
	}
	return n, nil
}

func (e *exporter) groups(ctx context.Context) (map[string]netdoc.Group, error) {
	out := map[string]netdoc.Group{}
	err := e.each(ctx, `SELECT name, description, coalesce(idp_id, ''), coalesce(idp_value, ''), idp_approve, idle_ms,
		confirm_ms FROM groups WHERE network_id = ? AND deleted_ms IS NULL`, func(r *sql.Rows) error {
		var n, idp string
		var g netdoc.Group
		var idle, confirm sql.NullInt64
		if err := r.Scan(&n, &g.Description, &idp, &g.IdpValue, &g.IdpApprove, &idle, &confirm); err != nil {
			return err
		}
		if idle.Valid { // plan 68 §4.10: the limits of the group layer
			v := netdoc.Duration(idle.Int64)
			g.Idle = &v
		}
		if confirm.Valid {
			v := netdoc.Duration(confirm.Int64)
			g.Confirm = &v
		}
		if idp != "" {
			var err error
			if g.Idp, err = name(e.idpN, idp, "IdP"); err != nil {
				return err
			}
		}
		out[n] = g
		return nil
	})
	return out, err
}

// memberships are the users of each group that no IdP manages (an IdP gives the members of its groups).
func (e *exporter) memberships(ctx context.Context) (map[string][]string, error) {
	out := map[string][]string{}
	if err := e.each(ctx, `SELECT name FROM groups WHERE network_id = ? AND deleted_ms IS NULL AND idp_id IS NULL`,
		func(r *sql.Rows) error {
			var n string
			if err := r.Scan(&n); err != nil {
				return err
			}
			out[n] = []string{}
			return nil
		}); err != nil {
		return nil, err
	}
	err := e.each(ctx, `SELECT g.name, u.login FROM user_groups ug JOIN groups g ON g.id = ug.group_id
		JOIN users u ON u.id = ug.user_id WHERE g.network_id = ? AND g.deleted_ms IS NULL AND g.idp_id IS NULL
		AND u.deleted_ms IS NULL`, func(r *sql.Rows) error {
		var g, login string
		if err := r.Scan(&g, &login); err != nil {
			return err
		}
		out[g] = append(out[g], login)
		return nil
	})
	return out, err
}

func (e *exporter) profiles(ctx context.Context) (map[string]netdoc.Profile, error) {
	out := map[string]netdoc.Profile{}
	byID := map[string]string{}
	if err := e.each(ctx, `SELECT id, name, approval_mode, outage_budget_ms, bootstrap_lifetime_ms, key_rotation_ms,
		max_replica_staleness_ms, lighthouse, relay, gateway, strict_outbound, enroll_without_quorum, debug_permitted,
		idle_ms, confirm_ms FROM profiles WHERE network_id = ? AND deleted_ms IS NULL`, func(r *sql.Rows) error {
		var id, n string
		var p netdoc.Profile
		var lighthouse, relay, gateway bool
		var idle, confirm sql.NullInt64
		if err := r.Scan(&id, &n, &p.ApprovalMode, &p.OutageBudget, &p.BootstrapLifetime, &p.KeyRotation,
			&p.MaxReplicaStaleness, &lighthouse, &relay, &gateway, &p.StrictOutbound, &p.EnrollWithoutQuorum,
			&p.DebugPermitted, &idle, &confirm); err != nil {
			return err
		}
		for _, f := range []struct {
			on   bool
			name string
		}{{gateway, "gateway"}, {lighthouse, "lighthouse"}, {relay, "relay"}} {
			if f.on {
				p.Flags = append(p.Flags, f.name)
			}
		}
		if idle.Valid {
			v := netdoc.Duration(idle.Int64)
			p.Idle = &v
		}
		if confirm.Valid {
			v := netdoc.Duration(confirm.Int64)
			p.Confirm = &v
		}
		out[n], byID[id] = p, n
		return nil
	}); err != nil {
		return nil, err
	}
	err := e.each(ctx, `SELECT pg.profile_id, pg.group_id FROM profile_groups pg JOIN profiles p ON p.id = pg.profile_id
		WHERE p.network_id = ? AND p.deleted_ms IS NULL`, func(r *sql.Rows) error {
		var pid, gid string
		if err := r.Scan(&pid, &gid); err != nil {
			return err
		}
		g, err := name(e.groupN, gid, "group")
		if err != nil {
			return err
		}
		p := out[byID[pid]]
		p.Groups = append(p.Groups, g)
		out[byID[pid]] = p
		return nil
	})
	return out, err
}

func (e *exporter) dns(ctx context.Context) (*netdoc.DNS, error) {
	out := &netdoc.DNS{Records: []netdoc.DNSRecord{}}
	err := e.each(ctx, `SELECT name, type, value, ttl_s FROM dns_records WHERE network_id = ?`, func(r *sql.Rows) error {
		var x netdoc.DNSRecord
		if err := r.Scan(&x.Name, &x.Type, &x.Value, &x.TTL); err != nil {
			return err
		}
		out.Records = append(out.Records, x)
		return nil
	})
	return out, err
}

func (e *exporter) routes(ctx context.Context) (map[string]netdoc.Route, error) {
	out := map[string]netdoc.Route{}
	byID := map[string]string{}
	if err := e.each(ctx, `SELECT id, name, cidrs, routed, site_connections FROM routes WHERE network_id = ?`,
		func(r *sql.Rows) error {
			var id, n, cidrs string
			var x netdoc.Route
			if err := r.Scan(&id, &n, &cidrs, &x.Routed, &x.SiteConnections); err != nil {
				return err
			}
			x.CIDRs = strings.Split(cidrs, "\n")
			out[n], byID[id] = x, n
			return nil
		}); err != nil {
		return nil, err
	}
	for _, g := range []struct{ query, kind string }{
		{`SELECT rg.route_id, rg.device_id, rg.weight FROM route_gateways rg JOIN routes r ON r.id = rg.route_id
			WHERE r.network_id = ?`, "device"},
		{`SELECT rg.route_id, rg.node_id, rg.weight FROM route_node_gateways rg JOIN routes r ON r.id = rg.route_id
			WHERE r.network_id = ?`, "node"},
	} {
		if err := e.each(ctx, g.query, func(r *sql.Rows) error {
			var rid, host string
			var gw netdoc.Gateway
			if err := r.Scan(&rid, &host, &gw.Weight); err != nil {
				return err
			}
			var err error
			if g.kind == "device" {
				gw.Device, err = name(e.deviceN, host, "device")
			} else {
				gw.Node, err = name(e.nodeN, host, "server node")
			}
			if err != nil {
				return err
			}
			x := out[byID[rid]]
			x.Gateways = append(x.Gateways, gw)
			out[byID[rid]] = x
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (e *exporter) exits(ctx context.Context) (*netdoc.Exits, error) {
	out := &netdoc.Exits{Nodes: map[string]netdoc.Gateway{}, Offers: []netdoc.ExitOffer{}}
	if err := e.each(ctx, `SELECT name, coalesce(device_id, ''), coalesce(node_id, '') FROM exit_nodes
		WHERE network_id = ?`, func(r *sql.Rows) error {
		var n, dev, node string
		if err := r.Scan(&n, &dev, &node); err != nil {
			return err
		}
		var h netdoc.Gateway
		var err error
		if dev != "" {
			h.Device, err = name(e.deviceN, dev, "device")
		} else {
			h.Node, err = name(e.nodeN, node, "server node")
		}
		out.Nodes[n] = h
		return err
	}); err != nil {
		return nil, err
	}
	err := e.each(ctx, `SELECT target_kind, target_id, mode, exit_node_ids, kill_switch, block_local_network, priority
		FROM exit_offers WHERE network_id = ? AND NOT (target_kind = 'group'
			AND target_id IN (SELECT id FROM groups WHERE deleted_ms IS NOT NULL))`, func(r *sql.Rows) error {
		var kind, target, ids string
		var o netdoc.ExitOffer
		if err := r.Scan(&kind, &target, &o.Mode, &ids, &o.KillSwitch, &o.BlockLocalNetwork, &o.Priority); err != nil {
			return err
		}
		var err error
		if kind == "profile" {
			o.Profile, err = name(e.profileN, target, "profile")
		} else {
			o.Group, err = name(e.groupN, target, "group")
		}
		if err != nil {
			return err
		}
		if o.KillSwitch == "default" {
			o.KillSwitch = ""
		}
		for _, id := range strings.Split(ids, "\n") {
			if id == "" {
				continue
			}
			x, err := name(e.exitN, id, "exit node")
			if err != nil {
				return err
			}
			o.ExitNodes = append(o.ExitNodes, x)
		}
		out.Offers = append(out.Offers, o)
		return nil
	})
	return out, err
}

// wireGuard is the WireGuard type (plan 58): the ranges, the gate, the bridges and the offers, not the peers.
func (e *exporter) wireGuard(ctx context.Context) (*netdoc.WireGuard, error) {
	out := &netdoc.WireGuard{}
	var r netdoc.WireGuardRanges
	var lifetime int64
	var perUser int32
	if err := e.q.QueryRowContext(ctx, `SELECT wireguard_cidr4, wireguard_cidr6, wireguard_max_lifetime_ms,
		wireguard_peers_per_user FROM networks WHERE id = ?`, e.net).Scan(&r.IPv4, &r.IPv6, &lifetime,
		&perUser); err != nil {
		return nil, err
	}
	if r != (netdoc.WireGuardRanges{}) {
		out.Ranges = &r
	}
	out.MaxLifetime = netdoc.Duration(lifetime)
	if perUser != netdoc.DefaultWireGuardPeersPerUser {
		out.PeersPerUser = &perUser
	}
	bridgeN := map[string]string{}
	if err := e.each(ctx, `SELECT id, name, coalesce(device_id, ''), coalesce(node_id, ''), endpoint, dns_forward
		FROM wireguard_bridges WHERE network_id = ? AND deleted_ms IS NULL`, func(rows *sql.Rows) error {
		var id, n, dev, node string
		var b netdoc.WireGuardBridge
		if err := rows.Scan(&id, &n, &dev, &node, &b.Endpoint, &b.DNSForward); err != nil {
			return err
		}
		var err error
		if dev != "" {
			b.Device, err = name(e.deviceN, dev, "device")
		} else {
			b.Node, err = name(e.nodeN, node, "server node")
		}
		if out.Bridges == nil {
			out.Bridges = map[string]netdoc.WireGuardBridge{}
		}
		out.Bridges[n], bridgeN[id] = b, n
		return err
	}); err != nil {
		return nil, err
	}
	err := e.each(ctx, `SELECT target_kind, target_id, bridge_ids, groups, approval FROM wireguard_offers
		WHERE network_id = ? AND NOT (target_kind = 'group'
			AND target_id IN (SELECT id FROM groups WHERE deleted_ms IS NOT NULL))`, func(rows *sql.Rows) error {
		var kind, target, bridges string
		var o netdoc.WireGuardOffer
		if err := rows.Scan(&kind, &target, &bridges, &o.Groups, &o.Approval); err != nil {
			return err
		}
		var err error
		if kind == "profile" {
			o.Profile, err = name(e.profileN, target, "profile")
		} else {
			o.Group, err = name(e.groupN, target, "group")
		}
		if err != nil {
			return err
		}
		for _, id := range strings.Split(bridges, "\n") {
			if id == "" {
				continue
			}
			b, err := name(bridgeN, id, "WireGuard bridge")
			if err != nil {
				return err
			}
			o.Bridges = append(o.Bridges, b)
		}
		if o.Groups == netdoc.DefaultWireGuardGroups {
			o.Groups = ""
		}
		if o.Approval == netdoc.DefaultWireGuardApproval {
			o.Approval = ""
		}
		out.Offers = append(out.Offers, o)
		return nil
	})
	return out, err
}

// services is the services type (plan 61 §10): the gate, the services of the admins (not the services that devices
// publish) and the offers. The hosts of a service are its identities on devices that are not revoked; a group that is
// deleted is not in it.
func (e *exporter) services(ctx context.Context) (*netdoc.Services, error) {
	out := &netdoc.Services{}
	if err := e.q.QueryRowContext(ctx, `SELECT device_services FROM networks WHERE id = ?`, e.net).Scan(
		&out.Gate); err != nil {
		return nil, err
	}
	if out.Gate == netdoc.DefaultServicesGate {
		out.Gate = ""
	}
	type svc struct {
		id, name, ports  string
		identity, strict bool
	}
	var list []svc
	if err := e.each(ctx, `SELECT id, name, ports, identity, identity_strict FROM services WHERE network_id = ?
		AND source = 'admin' AND state <> 'removed' ORDER BY name`, func(rows *sql.Rows) error {
		var s svc
		if err := rows.Scan(&s.id, &s.name, &s.ports, &s.identity, &s.strict); err != nil {
			return err
		}
		list = append(list, s)
		return nil
	}); err != nil {
		return nil, err
	}
	for _, s := range list {
		x := netdoc.Service{Hosts: []string{}, Identity: s.identity, IdentityStrict: s.strict}
		for _, p := range splitLines(s.ports) {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("the ports of the service %s: %w", s.name, err)
			}
			x.Ports = append(x.Ports, uint32(n))
		}
		hosts, err := column(ctx, e.q, `SELECT d.name FROM service_identities i JOIN devices d ON d.id = i.device_id
			WHERE i.service_id = ? AND i.removed_ms IS NULL AND d.state <> 'revoked' ORDER BY d.name`, s.id)
		if err != nil {
			return nil, err
		}
		x.Hosts = append(x.Hosts, hosts...)
		if x.Groups, err = column(ctx, e.q, `SELECT g.name FROM service_groups sg JOIN groups g ON g.id = sg.group_id
			WHERE sg.service_id = ? AND g.deleted_ms IS NULL ORDER BY g.name`, s.id); err != nil {
			return nil, err
		}
		if x.ZoneNames, err = column(ctx, e.q, `SELECT name FROM service_names WHERE service_id = ? ORDER BY name`,
			s.id); err != nil {
			return nil, err
		}
		if out.Services == nil {
			out.Services = map[string]netdoc.Service{}
		}
		out.Services[s.name] = x
	}
	type offer struct {
		kind, target string
		o            netdoc.ServiceOffer
	}
	var offers []offer
	if err := e.each(ctx, `SELECT target_kind, target_id, own, max, lifetime_ms, approval, zone_names, identity,
		identity_strict FROM service_offers
		WHERE network_id = ? AND NOT (target_kind = 'group'
			AND target_id IN (SELECT id FROM groups WHERE deleted_ms IS NOT NULL))`, func(rows *sql.Rows) error {
		var x offer
		var lifetime int64
		var zone string
		if err := rows.Scan(&x.kind, &x.target, &x.o.Own, &x.o.Max, &lifetime, &x.o.Approval, &zone,
			&x.o.Identity, &x.o.IdentityStrict); err != nil {
			return err
		}
		x.o.Lifetime, x.o.ZoneNames = netdoc.Duration(lifetime), splitLines(zone)
		if x.o.Approval == netdoc.DefaultServiceApproval {
			x.o.Approval = ""
		}
		offers = append(offers, x)
		return nil
	}); err != nil {
		return nil, err
	}
	for _, x := range offers {
		var err error
		if x.kind == "profile" {
			x.o.Profile, err = name(e.profileN, x.target, "profile")
		} else {
			x.o.Group, err = name(e.groupN, x.target, "group")
		}
		if err != nil {
			return nil, err
		}
		if x.o.Groups, err = column(ctx, e.q, `SELECT g.name FROM service_offer_groups o JOIN groups g
			ON g.id = o.group_id WHERE o.network_id = ? AND o.target_kind = ? AND o.target_id = ?
			AND g.deleted_ms IS NULL ORDER BY g.name`, e.net, x.kind, x.target); err != nil {
			return nil, err
		}
		out.Offers = append(out.Offers, x.o)
	}
	return out, nil
}

func (e *exporter) settings(ctx context.Context) (*netdoc.Settings, error) {
	out := &netdoc.Settings{Network: map[string]netdoc.Setting{}, Profiles: map[string]map[string]netdoc.Setting{},
		Groups: map[string]map[string]netdoc.Setting{}}
	err := e.each(ctx, `SELECT layer, target_id, key, value, rule, priority FROM settings
		WHERE network_id = ? AND layer IN ('network', 'profile', 'group') AND NOT (layer = 'group'
			AND target_id IN (SELECT id FROM groups WHERE deleted_ms IS NOT NULL))`, func(r *sql.Rows) error {
		var layer, target, key string
		var s netdoc.Setting
		if err := r.Scan(&layer, &target, &key, &s.Value, &s.Rule, &s.Priority); err != nil {
			return err
		}
		switch layer {
		case "network":
			s.Priority = 0
			out.Network[key] = s
		case "profile":
			n, err := name(e.profileN, target, "profile")
			if err != nil {
				return err
			}
			s.Priority = 0
			if out.Profiles[n] == nil {
				out.Profiles[n] = map[string]netdoc.Setting{}
			}
			out.Profiles[n][key] = s
		case "group":
			n, err := name(e.groupN, target, "group")
			if err != nil {
				return err
			}
			if out.Groups[n] == nil {
				out.Groups[n] = map[string]netdoc.Setting{}
			}
			out.Groups[n][key] = s
		}
		return nil
	})
	return out, err
}

// nodes are the participant settings of the active server nodes.
func (e *exporter) nodes(ctx context.Context) (map[string]netdoc.Node, error) {
	out := map[string]netdoc.Node{}
	byID := map[string]string{}
	if err := e.each(ctx, `SELECT id, name, strict_outbound, relay FROM nodes WHERE network_id = ? AND state = 'active'`,
		func(r *sql.Rows) error {
			var id, n string
			var x netdoc.Node
			if err := r.Scan(&id, &n, &x.StrictOutbound, &x.Relay); err != nil {
				return err
			}
			out[n], byID[id] = x, n
			return nil
		}); err != nil {
		return nil, err
	}
	err := e.each(ctx, `SELECT ng.node_id, ng.group_id FROM node_groups ng JOIN nodes n ON n.id = ng.node_id
		WHERE n.network_id = ? AND n.state = 'active'`, func(r *sql.Rows) error {
		var nid, gid string
		if err := r.Scan(&nid, &gid); err != nil {
			return err
		}
		g, err := name(e.groupN, gid, "group")
		if err != nil {
			return err
		}
		x := out[byID[nid]]
		x.Groups = append(x.Groups, g)
		out[byID[nid]] = x
		return nil
	})
	return out, err
}

// idps are the IdPs with their clients (a secret only as a reference, plan 43 §3.4) and the settings that are not the
// default (IdpSettings).
func (e *exporter) idps(ctx context.Context) (map[string]netdoc.Idp, error) {
	out := map[string]netdoc.Idp{}
	byID := map[string]string{}
	if err := e.each(ctx, `SELECT id, name, issuer, key_claim, login_claim, coupling, insecure_http, refresh_interval_ms,
		browser_max_age_ms, auth_max_age_ms, unreachable_grace_ms, unreachable_resume, mass_refusal_percent,
		mass_refusal_min, logout_effect, max_idp_groups, scim_mass_percent, scim_mass_min, scim_mass_window_ms
		FROM idps WHERE network_id = ?`, func(r *sql.Rows) error {
		var id, n string
		var x netdoc.Idp
		var s netdoc.IdpSettings
		if err := r.Scan(&id, &n, &x.Issuer, &x.KeyClaim, &x.LoginClaim, &x.Coupling, &x.InsecureHTTP,
			&s.RefreshInterval, &s.BrowserMaxAge, &s.AuthMaxAge, &s.UnreachableGrace, &s.UnreachableResume,
			&s.MassRefusalPercent, &s.MassRefusalMin, &s.LogoutEffect, &s.MaxIdpGroups, &s.ScimMassPercent,
			&s.ScimMassMin, &s.ScimMassWindow); err != nil {
			return err
		}
		def, err := IdpSettings(nil, x.Coupling)
		if err != nil {
			return err
		}
		withoutDefaults(&s, def)
		if s != (netdoc.IdpSettings{}) {
			x.Settings = &s
		}
		if x.KeyClaim == netdoc.DefaultKeyClaim {
			x.KeyClaim = ""
		}
		if x.LoginClaim == netdoc.DefaultLoginClaim {
			x.LoginClaim = ""
		}
		if x.Coupling == netdoc.DefaultCoupling {
			x.Coupling = ""
		}
		x.Clients = map[string]netdoc.IdpClient{}
		out[n], byID[id] = x, n
		return nil
	}); err != nil {
		return nil, err
	}
	err := e.each(ctx, `SELECT c.idp_id, c.kind, c.client_id, c.auth FROM idp_clients c JOIN idps i ON i.id = c.idp_id
		WHERE i.network_id = ?`, func(r *sql.Rows) error {
		var iid string
		var kind string
		var c netdoc.IdpClient
		if err := r.Scan(&iid, &kind, &c.ID, &c.Auth); err != nil {
			return err
		}
		n := byID[iid]
		if c.Auth == "secret" {
			c.Secret = &netdoc.SecretRef{Ref: netdoc.SecretPath(n, kind)}
		}
		out[n].Clients[kind] = c
		return nil
	})
	return out, err
}

// withoutDefaults sets each field of s that is the default def to the zero value (the document leaves it out).
func withoutDefaults(s *netdoc.IdpSettings, def interface {
	GetRefreshIntervalMs() int64
	GetBrowserMaxAgeMs() int64
	GetAuthMaxAgeMs() int64
	GetUnreachableGraceMs() int64
	GetUnreachableResume() string
	GetMassRefusalPercent() uint32
	GetMassRefusalMin() uint32
	GetLogoutEffect() string
	GetMaxIdpGroups() uint32
	GetScimMassPercent() uint32
	GetScimMassMin() uint32
	GetScimMassWindowMs() int64
}) {
	zd := func(v *netdoc.Duration, d int64) {
		if int64(*v) == d {
			*v = 0
		}
	}
	zu := func(v *uint32, d uint32) {
		if *v == d {
			*v = 0
		}
	}
	zs := func(v *string, d string) {
		if *v == d {
			*v = ""
		}
	}
	zd(&s.RefreshInterval, def.GetRefreshIntervalMs())
	zd(&s.BrowserMaxAge, def.GetBrowserMaxAgeMs())
	zd(&s.AuthMaxAge, def.GetAuthMaxAgeMs())
	zd(&s.UnreachableGrace, def.GetUnreachableGraceMs())
	zs(&s.UnreachableResume, def.GetUnreachableResume())
	zu(&s.MassRefusalPercent, def.GetMassRefusalPercent())
	zu(&s.MassRefusalMin, def.GetMassRefusalMin())
	zs(&s.LogoutEffect, def.GetLogoutEffect())
	zu(&s.MaxIdpGroups, def.GetMaxIdpGroups())
	zu(&s.ScimMassPercent, def.GetScimMassPercent())
	zu(&s.ScimMassMin, def.GetScimMassMin())
	zd(&s.ScimMassWindow, def.GetScimMassWindowMs())
}

// options are all network options (the export writes each option, plan 43 §3.6).
func (e *exporter) options(ctx context.Context) (*netdoc.Options, error) {
	var otlp string
	var audit, unmanaged, history netdoc.Duration
	var debug, presence, paths, access, routing bool
	idle, life := &netdoc.NetworkIdle{}, &netdoc.Lifecycle{}
	if err := e.q.QueryRowContext(ctx, `SELECT otlp_endpoint, audit_retention_ms, debug_allowed, presence, path_reports,
		path_history_ms, request_access, unmanaged_max_lifetime_ms, idle_user_ms, idle_service_ms, confirm_user_ms,
		confirm_service_ms, restricted_ms, pending_expiry_ms, restricted_for_users, node_routing FROM networks
		WHERE id = ?`, e.net).Scan(&otlp, &audit, &debug, &presence, &paths, &history, &access, &unmanaged, &idle.User,
		&idle.Service, &idle.ConfirmUser, &idle.ConfirmService, &life.Restricted, &life.PendingExpiry,
		&life.RestrictedForUsers, &routing); err != nil {
		return nil, err
	}
	// The option maxDevicesPerUser only after its gate: a node of an older release refuses the key.
	var limit sql.NullInt64
	if err := e.q.QueryRowContext(ctx, `SELECT CASE WHEN EXISTS (SELECT 1 FROM enabled_features WHERE feature = ?)
		THEN device_limit END FROM networks WHERE id = ?`, featureDeviceLimit, e.net).Scan(&limit); err != nil {
		return nil, err
	}
	var maxDevices *int64
	if limit.Valid {
		maxDevices = &limit.Int64
	}
	return &netdoc.Options{MaxDevicesPerUser: maxDevices, OtlpEndpoint: &otlp, AuditRetention: &audit, DebugAllowed: &debug, Presence: &presence,
		PathReports: &netdoc.PathReports{Enabled: paths, History: history}, RequestAccess: &access,
		UnmanagedMaxLifetime: &unmanaged, Idle: idle, Lifecycle: life, NodeRouting: &routing}, nil
}

// DocResolver gives the IDs of the objects of the state by name, new IDs, and the device members of a group: the
// netdoc.Resolver of the plan on a server node (plan 43 §4.3).
type DocResolver struct {
	byKind  map[string]map[string]string // kind → name → ID
	devices map[string][]string          // group ID → its device members
	now     func() time.Time
}

// NewDocResolver reads the names of the state (one read: the caller gives a read transaction).
func NewDocResolver(ctx context.Context, q querier, now func() time.Time) (*DocResolver, error) {
	var netID string
	if err := q.QueryRowContext(ctx, `SELECT id FROM networks`).Scan(&netID); err != nil {
		return nil, err
	}
	e := &exporter{q: q, net: netID}
	r := &DocResolver{byKind: map[string]map[string]string{}, devices: map[string][]string{}, now: now}
	for kind, query := range map[string]string{
		netdoc.KindGroup:   `SELECT name, id FROM groups WHERE network_id = ? AND deleted_ms IS NULL`,
		netdoc.KindProfile: `SELECT name, id FROM profiles WHERE network_id = ? AND deleted_ms IS NULL`,
		netdoc.KindUser:    `SELECT login, id FROM users WHERE network_id = ? AND deleted_ms IS NULL`,
		netdoc.KindDevice:  `SELECT name, id FROM devices WHERE network_id = ? AND state <> 'revoked'`,
		netdoc.KindNode:    `SELECT name, id FROM nodes WHERE network_id = ? AND state = 'active'`,
		netdoc.KindIdp:     `SELECT name, id FROM idps WHERE network_id = ?`,
		netdoc.KindExit:    `SELECT name, id FROM exit_nodes WHERE network_id = ?`,
		netdoc.KindRoute:   `SELECT name, id FROM routes WHERE network_id = ?`,
		netdoc.KindDNS:     `SELECT name || ' ' || type || ' ' || value, id FROM dns_records WHERE network_id = ?`,
		netdoc.KindK8s:     `SELECT name, id FROM k8s_clusters WHERE network_id = ?`,
		netdoc.KindClass:   `SELECT name, id FROM workload_classes WHERE network_id = ?`,
		netdoc.KindBridge:  `SELECT name, id FROM wireguard_bridges WHERE network_id = ? AND deleted_ms IS NULL`,
		netdoc.KindService: `SELECT name, id FROM services WHERE network_id = ? AND source = 'admin'
			AND state <> 'removed'`,
	} {
		m, err := e.pairs(ctx, query)
		if err != nil {
			return nil, err
		}
		r.byKind[kind] = m
	}
	err := e.each(ctx, `SELECT dg.group_id, dg.device_id FROM device_groups dg JOIN groups g ON g.id = dg.group_id
		WHERE g.network_id = ? ORDER BY dg.device_id`, func(rows *sql.Rows) error {
		var g, dev string
		if err := rows.Scan(&g, &dev); err != nil {
			return err
		}
		r.devices[g] = append(r.devices[g], dev)
		return nil
	})
	return r, err
}

// ID is the ID of the object kind with the name.
func (r *DocResolver) ID(kind, name string) (string, bool) {
	id, ok := r.byKind[kind][name]
	return id, ok
}

// NewID is a new ID of the kind.
func (r *DocResolver) NewID(kind string) (string, error) {
	prefix, ok := map[string]string{netdoc.KindGroup: ids.Group, netdoc.KindProfile: ids.Profile,
		netdoc.KindIdp: ids.Idp, netdoc.KindExit: ids.ExitNode, netdoc.KindRoute: ids.Route,
		netdoc.KindDNS: ids.DNSRecord, netdoc.KindK8s: ids.K8sCluster, netdoc.KindBridge: ids.WireGuardBridge,
		netdoc.KindService: ids.DeviceService, netdoc.KindClass: ids.WorkloadClass}[kind]
	if !ok {
		return "", fmt.Errorf("the document does not make a %s", kind)
	}
	return ids.New(prefix, r.now())
}

// DeviceMembers are the devices in the group (they stay: a document has only users).
func (r *DocResolver) DeviceMembers(groupID string) []string { return r.devices[groupID] }

// DriftRevision is a revision without a document that changed an object type after its last document.
type DriftRevision struct {
	Number uint64
	Author string // the login
	TimeMs int64
	Origin string
}

// TypeDrift is the state of one object type against its last applied document (plan 43 §5.2).
type TypeDrift struct {
	Type         string
	Revision     uint64 // the revision of the last document
	DocumentHash []byte
	Origin       string
	Drifted      bool            // the state of the type is not the section of the last document
	Lines        []string        // the changes since the document
	Revisions    []DriftRevision // the revisions without a document that changed the type after it
}

// Drift compares each object type of types (empty: all) that has an applied document with the state (plan 43 §5.2):
// a change in a frontend, a rollback or an event after the document is drift.
func Drift(ctx context.Context, q querier, types []string) ([]TypeDrift, error) {
	if len(types) == 0 {
		types = netdoc.Types
	}
	var out []TypeDrift
	for _, t := range types {
		td := TypeDrift{Type: t}
		var section []byte
		err := q.QueryRowContext(ctx, `SELECT revision, document_hash, origin, section FROM config_documents WHERE type = ?`,
			t).Scan(&td.Revision, &td.DocumentHash, &td.Origin, &section)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		old, err := netdoc.Parse(section)
		if err != nil {
			return nil, fmt.Errorf("drift %s: the recorded section: %w", t, err)
		}
		now, err := ExportDocument(ctx, q, []string{t})
		if err != nil {
			return nil, err
		}
		cur, err := netdoc.Write(now)
		if err != nil {
			return nil, err
		}
		if string(cur) != string(section) {
			td.Drifted = true
			old.Network = now.Network // a renamed network is not drift of a type
			p, err := netdoc.Diff(old, now, nameResolver{})
			if err != nil {
				return nil, err
			}
			td.Lines = p.Lines
		}
		if td.Revisions, err = driftRevisions(ctx, q, t, td.Revision); err != nil {
			return nil, err
		}
		out = append(out, td)
	}
	return out, nil
}

// driftRevisions are the revisions after rev without a document with an operation of the type t.
func driftRevisions(ctx context.Context, q querier, t string, rev uint64) ([]DriftRevision, error) {
	rows, err := q.QueryContext(ctx, `SELECT r.number, r.applied_ms, coalesce(u.login, ''), c.signed
		FROM revisions r JOIN change_sets c ON c.id = r.change_set_id LEFT JOIN users u ON u.id = c.author_user_id
		WHERE r.number > ? ORDER BY r.number`, rev)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DriftRevision
	for rows.Next() {
		var d DriftRevision
		var signed []byte
		if err := rows.Scan(&d.Number, &d.TimeMs, &d.Author, &signed); err != nil {
			return nil, err
		}
		s := &signv1.Signed{}
		cs := &raftv1.ChangeSet{}
		if proto.Unmarshal(signed, s) != nil || proto.Unmarshal(s.GetBody(), cs) != nil || len(cs.GetDocumentHash()) > 0 {
			continue
		}
		if slices.ContainsFunc(cs.GetOperations(), func(op *raftv1.Operation) bool { return docType(op) == t }) {
			d.Origin = cs.GetOrigin()
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// nameResolver names the objects of the drift lines (no IDs: the lines only).
type nameResolver struct{}

func (nameResolver) ID(_, name string) (string, bool)  { return name, true }
func (nameResolver) NewID(kind string) (string, error) { return "new " + kind, nil }
func (nameResolver) DeviceMembers(string) []string     { return nil }
