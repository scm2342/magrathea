// Package statemodel reads the compiler model (plans/17) from the replicated state: the hosts with their
// certificate names and groups, and the policy. The server (the configurations), the FSM (the effects of a change
// set, plans/19) and the preview use this one implementation, so that the effects that an approver signs are the
// effects that the FSM calculates.
package statemodel

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/policy"
)

// CanonicalAPIPort is the API port of the model for the effects (plans/19): the port is a setting of each node,
// not part of the replicated state; the FSM and the preview use this value, so that the effects hash is the same.
const CanonicalAPIPort = 4242

// Querier is *sql.DB or *sql.Tx.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func list(ctx context.Context, q Querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Groups returns the groups of the operational certificate of a device (plans/02): the groups of its profile, of
// the device, and of its owner, with the reserved groups (pki.OperationalGroups). With removedOwner (release 0.33.2;
// in the state machine behind the gate check/fixes-0.33.2), a removed owner has no per-user group: its login is its
// ID after the removal (release 0.17), which is not a valid login, and its devices are revoked.
func Groups(ctx context.Context, q Querier, deviceID, profileID, ownerUserID, ownerLogin string, removedOwner bool) ([]string, error) {
	if removedOwner && ownerUserID != "" {
		var removed bool
		if err := q.QueryRowContext(ctx, `SELECT deleted_ms IS NOT NULL FROM users WHERE id = ?`, ownerUserID).
			Scan(&removed); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if removed {
			ownerLogin = ""
		}
	}
	// The device of a Kubernetes Service (plan 56 §11.1): the groups of its profile and of the device, and mg:service
	// in place of mg:member. It has no owner, and no restriction.
	// An instance of a workload class (plan 73 §2) is the same.
	var service bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM k8s_proxies WHERE device_id = ?1)
		OR EXISTS (SELECT 1 FROM workload_instances WHERE device_id = ?1)`, deviceID).
		Scan(&service); err != nil {
		return nil, err
	}
	if service {
		return serviceGroups(ctx, q, deviceID, profileID)
	}
	// Plan 79 §4.4 (G-06): after the gate gatekeeper/verdicts, a device with a cause (the consent gate or a gatekeeper,
	// the view restricted_devices) gets only mg:restricted, also when it is auto-restricted: the blocklist then blocks
	// its certificate with mg:new-device. Before the gate, the order of release 0.59.
	gate, err := gatekeeperGate(ctx, q)
	if err != nil {
		return nil, err
	}
	var restricted bool
	if gate {
		if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM restricted_devices WHERE device_id = ?)`,
			deviceID).Scan(&restricted); err != nil {
			return nil, err
		}
	}
	if restricted {
		return []string{policy.GroupRestricted}, nil
	}
	// An auto-restricted device (release 0.17, plans/29): only mg:new-device until its promotion.
	if err := q.QueryRowContext(ctx, `SELECT restricted_until_ms IS NOT NULL FROM devices WHERE id = ?`, deviceID).
		Scan(&restricted); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if restricted {
		return []string{policy.GroupNewDevice}, nil
	}
	// A device that the gate of the documents restricted (release 0.35, plan 47 §4.4): only mg:restricted until the
	// acceptance; it reaches only the server nodes.
	if err := q.QueryRowContext(ctx, `SELECT consent_restricted_ms IS NOT NULL FROM devices WHERE id = ?`, deviceID).
		Scan(&restricted); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if restricted {
		return []string{policy.GroupRestricted}, nil
	}
	groups, err := baseGroups(ctx, q, deviceID, profileID, ownerUserID, ownerLogin)
	if err != nil {
		return nil, err
	}
	// Plan 77 §4.4 (ADR-0104 item 5): the identity epoch of the device, mg:epoch-<n>. A token entitlement (no device
	// ID) has none. Only after the gate services/identity-cert (the column of migration 96; before the gate no device
	// has an epoch).
	epoch, err := identityEpoch(ctx, q, deviceID)
	if err != nil {
		return nil, err
	}
	return WithEpochGroup(groups, epoch), nil
}

// WithEpochGroup returns the groups with mg:epoch-<epoch>, sorted, when the groups are the groups of a member
// (mg:member: not a restricted device and not a device of a service) and epoch > 0; else the groups unchanged.
func WithEpochGroup(groups []string, epoch int64) []string {
	if epoch <= 0 || !slices.Contains(groups, pki.GroupMember) {
		return groups
	}
	out := append(slices.Clone(groups), pki.GroupEpochPrefix+strconv.FormatInt(epoch, 10))
	slices.Sort(out)
	return out
}

// IdentityEpochs returns the identity epoch of each device with one (empty before the gate services/identity-cert).
func IdentityEpochs(ctx context.Context, q Querier) (map[string]int64, error) {
	out := map[string]int64{}
	var gate bool
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`, FeatureIdentityCert).
		Scan(&gate); err != nil || !gate {
		return out, err
	}
	rows, err := q.QueryContext(ctx, `SELECT id, identity_epoch FROM devices WHERE identity_epoch IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var e int64
		if err := rows.Scan(&id, &e); err != nil {
			return nil, err
		}
		out[id] = e
	}
	return out, rows.Err()
}

// FeatureGatekeeper is the gate of plan 79 (fsm.FeatureGatekeeper).
const FeatureGatekeeper = "gatekeeper/verdicts"

// gatekeeperGate reports whether the gate gatekeeper/verdicts is enabled. Before it, the readers do not read the tables
// and the views of the gatekeepers: the network has no gatekeeper.
func gatekeeperGate(ctx context.Context, q Querier) (bool, error) {
	var gate bool
	err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`, FeatureGatekeeper).
		Scan(&gate)
	return gate, err
}

// FeatureIdentityCert is the gate of plan 77 (fsm.FeatureIdentityCert).
const FeatureIdentityCert = "services/identity-cert"

// identityEpoch returns the identity epoch of the device (0: none, or the gate services/identity-cert is not enabled).
func identityEpoch(ctx context.Context, q Querier, deviceID string) (int64, error) {
	if deviceID == "" {
		return 0, nil
	}
	var gate bool
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`, FeatureIdentityCert).
		Scan(&gate); err != nil || !gate {
		return 0, err
	}
	var epoch sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT identity_epoch FROM devices WHERE id = ?`, deviceID).Scan(&epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return epoch.Int64, err
}

// WithoutEpochGroups returns the groups without mg:epoch-<n> (the compiler model and the texts of the review: an epoch
// changes only the certificate).
func WithoutEpochGroups(groups []string) []string {
	return slices.DeleteFunc(slices.Clone(groups), func(g string) bool { return strings.HasPrefix(g, pki.GroupEpochPrefix) })
}

// baseGroups are the groups of a device without a restriction: of its profile, of the device and of its owner.
func baseGroups(ctx context.Context, q Querier, deviceID, profileID, ownerUserID, ownerLogin string) ([]string, error) {
	profileGroups, err := list(ctx, q, `SELECT g.name FROM profile_groups pg JOIN groups g ON g.id = pg.group_id
		WHERE pg.profile_id = ? AND g.deleted_ms IS NULL`, profileID)
	if err != nil {
		return nil, err
	}
	deviceGroups, err := list(ctx, q, `SELECT g.name FROM device_groups dg JOIN groups g ON g.id = dg.group_id
		WHERE dg.device_id = ? AND g.deleted_ms IS NULL`, deviceID)
	if err != nil {
		return nil, err
	}
	ownerGroups, err := list(ctx, q, `SELECT g.name FROM user_groups ug JOIN groups g ON g.id = ug.group_id
		WHERE ug.user_id = ? AND g.deleted_ms IS NULL`, ownerUserID)
	if err != nil {
		return nil, err
	}
	return pki.OperationalGroups(profileGroups, deviceGroups, ownerGroups, ownerLogin)
}

// serviceGroups are the groups of the device of a Kubernetes Service.
func serviceGroups(ctx context.Context, q Querier, deviceID, profileID string) ([]string, error) {
	profileGroups, err := list(ctx, q, `SELECT g.name FROM profile_groups pg JOIN groups g ON g.id = pg.group_id
		WHERE pg.profile_id = ? AND g.deleted_ms IS NULL`, profileID)
	if err != nil {
		return nil, err
	}
	deviceGroups, err := list(ctx, q, `SELECT g.name FROM device_groups dg JOIN groups g ON g.id = dg.group_id
		WHERE dg.device_id = ? AND g.deleted_ms IS NULL`, deviceID)
	if err != nil {
		return nil, err
	}
	return pki.ServiceGroups(profileGroups, deviceGroups)
}

// NodeGroups returns the groups of the operational certificate of a server node (plan 26, ADR-0037): its groups and
// mg:member, sorted.
func NodeGroups(ctx context.Context, q Querier, nodeID string) ([]string, error) {
	groups, err := list(ctx, q, `SELECT g.name FROM node_groups ng JOIN groups g ON g.id = ng.group_id
		WHERE ng.node_id = ? AND g.deleted_ms IS NULL`, nodeID)
	if err != nil {
		return nil, err
	}
	return pki.OperationalGroups(nil, groups, nil, "")
}

// CertName is the name of the operational certificate (plans/02, plans/10): <device>.<login>.<zone> for a device of
// a user, <device>.<zone> for a service device.
func CertName(device, ownerLogin, zone string) string {
	if ownerLogin != "" {
		return device + "." + ownerLogin + "." + zone
	}
	return device + "." + zone
}

// Model returns the compiler model of the network: the active server nodes and all devices that are not revoked,
// sorted by ID.
func Model(ctx context.Context, q Querier, networkID, zone string, apiPort uint16) (*policy.Model, error) {
	model := &policy.Model{APIPort: apiPort}
	// auto-restricted (release 0.17): the server nodes accept mg:new-device at the API port while the gate is open
	// (the ratchet records it), also when no device is restricted now: a promoted device renews with its restricted
	// certificate. Before the gate, all nodes compile the same configuration as before.
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = 'check/auto-restricted'`).
		Scan(&model.Restricted); err != nil {
		return nil, err
	}
	// The documents (release 0.35, plan 47 §4.4): the server nodes accept mg:restricted at the API port when the
	// network has a document (PutDocument needs the gate op/78; the rows stay after a retirement), so that a
	// restricted device can accept. Before, all nodes compile the same configuration as before. Plan 79 §4.4 (G-01):
	// also when the network has a gatekeeper that is not revoked (CreateGatekeeper needs the gate gatekeeper/verdicts),
	// so that a device that a gatekeeper restricts renews and sees the reason.
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM documents)`).Scan(&model.Consent); err != nil {
		return nil, err
	}
	if gate, err := gatekeeperGate(ctx, q); err != nil {
		return nil, err
	} else if gate && !model.Consent {
		if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM gatekeepers WHERE network_id = ?
			AND revoked_ms IS NULL)`, networkID).Scan(&model.Consent); err != nil {
			return nil, err
		}
	}
	// Kubernetes Services (release 0.47, plan 56 §11.1): the server nodes accept mg:service at the API port when the
	// network has a cluster (PutK8sCluster needs the gate op/97). Before, all nodes compile the same configuration.
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM k8s_clusters WHERE network_id = ?`, networkID).
		Scan(&model.Services); err != nil {
		return nil, err
	}
	// S-114 (SR-2026-12-04b): a device selector does not reach an auto-restricted device, after the gate.
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = 'check/fixes-0.35'`).
		Scan(&model.Fixes035); err != nil {
		return nil, err
	}
	nrows, err := q.QueryContext(ctx, `SELECT id, name, ip4, ip6, strict_outbound FROM nodes WHERE network_id = ? AND state = 'active' ORDER BY id`, networkID)
	if err != nil {
		return nil, err
	}
	for nrows.Next() {
		var id, name, ip4, ip6 string
		var strict bool
		if err := nrows.Scan(&id, &name, &ip4, &ip6, &strict); err != nil {
			nrows.Close()
			return nil, err
		}
		h := policy.Host{ID: id, Node: name, CertName: id, Groups: []string{policy.GroupMember}, Operational: true,
			Server: true, StrictOutbound: strict}
		h.IP4, _ = netip.ParseAddr(ip4)
		h.IP6, _ = netip.ParseAddr(ip6)
		model.Hosts = append(model.Hosts, h)
	}
	nrows.Close()
	if err := nrows.Err(); err != nil {
		return nil, err
	}
	for i := range model.Hosts { // only the nodes so far
		if model.Hosts[i].Groups, err = NodeGroups(ctx, q, model.Hosts[i].ID); err != nil {
			return nil, err
		}
	}
	if model.Routes, err = Routes(ctx, q, networkID); err != nil {
		return nil, err
	}
	unsafe := map[string][]netip.Prefix{}
	for _, rt := range model.Routes {
		for _, g := range rt.Gateways {
			unsafe[g.HostID] = append(unsafe[g.HostID], rt.CIDRs...)
		}
	}
	if model.Exits, err = Exits(ctx, q, networkID); err != nil {
		return nil, err
	}
	exitNets, err := ExitNetworks(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, e := range model.Exits {
		unsafe[e.HostID] = append(unsafe[e.HostID], exitNets...)
	}
	for i := range model.Hosts { // only the nodes so far (plan 27)
		model.Hosts[i].UnsafeNetworks = SortPrefixes(unsafe[model.Hosts[i].ID])
	}
	type device struct {
		id, name, state, user, profile, login, ip4, ip6 string
		strict, workload                                bool
	}
	rows, err := q.QueryContext(ctx, `SELECT d.id, d.name, d.state, coalesce(d.owner_user_id, ''),
			coalesce(d.owner_profile_id, ''), coalesce(u.login, ''), coalesce(p.strict_outbound, 0), d.ip4, d.ip6,
			EXISTS (SELECT 1 FROM workload_instances i WHERE i.device_id = d.id)
		FROM devices d LEFT JOIN users u ON u.id = d.owner_user_id LEFT JOIN profiles p ON p.id = d.owner_profile_id
		WHERE d.network_id = ? AND d.state <> 'revoked' ORDER BY d.id`, networkID)
	if err != nil {
		return nil, err
	}
	var devices []device
	for rows.Next() {
		var d device
		if err := rows.Scan(&d.id, &d.name, &d.state, &d.user, &d.profile, &d.login, &d.strict, &d.ip4, &d.ip6, &d.workload); err != nil {
			rows.Close()
			return nil, err
		}
		devices = append(devices, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, d := range devices {
		h := policy.Host{ID: d.id, Device: d.name, StrictOutbound: d.strict, Operational: d.state == "active",
			Workload: d.workload}
		h.IP4, _ = netip.ParseAddr(d.ip4)
		h.IP6, _ = netip.ParseAddr(d.ip6)
		if h.Operational {
			h.UnsafeNetworks = SortPrefixes(unsafe[d.id])
			h.CertName = CertName(d.name, d.login, zone)
			if h.Groups, err = Groups(ctx, q, d.id, d.profile, d.user, d.login, false); err != nil {
				return nil, err
			}
			h.Groups = WithoutEpochGroups(h.Groups) // plan 77 §4.4: the epoch is not a group of the policy
			if slices.Equal(h.Groups, []string{policy.GroupNewDevice}) {
				model.Restricted = true // (the gate is open: the device exists)
			}
		}
		model.Hosts = append(model.Hosts, h)
	}
	// The destinations for the repair of the devices that only gatekeepers restrict (plan 79 §4.8): before the gate
	// and without a destination the model is as before.
	repairs, err := Repairs(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	for i := range model.Hosts {
		if h := &model.Hosts[i]; h.Operational && slices.Equal(h.Groups, []string{policy.GroupRestricted}) {
			h.Repairs = repairs[h.ID]
		}
	}
	if err := hostFeatures(ctx, q, model); err != nil {
		return nil, err
	}
	// The WireGuard bridges (plan 58): their identities, and the active peers. Without a bridge the model is as before.
	if err := WireGuard(ctx, q, networkID, model); err != nil {
		return nil, err
	}
	// The identities of the services of devices (plan 61): without the gate the model is as before.
	if err := Services(ctx, q, networkID, zone, model); err != nil {
		return nil, err
	}
	return model, nil
}

// NodeRouting reports whether the gate of the routing on server nodes is on (plan 27, ADR-0038). When it is off, the
// routes and exit nodes on server nodes stay in the state, but the model has them not.
func NodeRouting(ctx context.Context, q Querier, networkID string) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT node_routing FROM networks WHERE id = ?`, networkID).Scan(&on)
	return on, err
}

// Routes returns the routes of the network (plans/24), sorted by name, each with its gateways that are not revoked
// (sorted by the host ID): devices, and active server nodes when the gate is on (plan 27).
func Routes(ctx context.Context, q Querier, networkID string) ([]policy.Route, error) {
	nodes, err := NodeRouting(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	grants, err := LoadGrants(ctx, q, networkID) // plan 47 §6.2: only the accepted roles of a device of a user
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT r.name, r.cidrs, coalesce(g.host, ''), coalesce(g.weight, 0)
		FROM routes r LEFT JOIN (
			SELECT route_id, device_id AS host, weight FROM route_gateways
				WHERE device_id IN (SELECT id FROM devices WHERE state <> 'revoked')
			UNION ALL SELECT route_id, node_id, weight FROM route_node_gateways
				WHERE ? AND node_id IN (SELECT id FROM nodes WHERE state = 'active')
		) g ON g.route_id = r.id
		WHERE r.network_id = ? ORDER BY r.name, g.host`, nodes, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Route
	for rows.Next() {
		var name, cidrs, device string
		var weight int
		if err := rows.Scan(&name, &cidrs, &device, &weight); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].Name != name {
			rt := policy.Route{Name: name}
			for _, c := range strings.Split(cidrs, "\n") {
				p, err := netip.ParsePrefix(c)
				if err != nil {
					return nil, err
				}
				rt.CIDRs = append(rt.CIDRs, p)
			}
			out = append(out, rt)
		}
		if device != "" && grants.CarrierAllowsRoute(device, name, strings.Split(cidrs, "\n")) {
			rt := &out[len(out)-1]
			rt.Gateways = append(rt.Gateways, policy.Gateway{HostID: device, Weight: weight})
		}
	}
	return out, rows.Err()
}

// FeatureExitPublicRanges is the gate of question 496 (ADR-0090; the same as in the state machine): after it, the
// certificate of an exit node has only the public ranges (policy.PublicRanges), not DefaultRoutes.
const FeatureExitPublicRanges = "check/exit-public-ranges"

// DefaultRoutes are the unsafe networks of an exit node (plans/24) without the gate FeatureExitPublicRanges.
var DefaultRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// ExitNetworks are the unsafe networks of the certificate of an exit node: with the gate FeatureExitPublicRanges only
// the public ranges (question 496, ADR-0090: a cidr rule for a WireGuard peer matches only the source address, and
// an exit node with 0.0.0.0/0 could send as the peer), else DefaultRoutes. The ratchet enabled_features decides, so
// that each voter computes the same entitlement.
func ExitNetworks(ctx context.Context, q Querier) ([]netip.Prefix, error) {
	var on bool
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`,
		FeatureExitPublicRanges).Scan(&on); err != nil {
		return nil, err
	}
	if on {
		return policy.PublicRanges(), nil
	}
	return slices.Clone(DefaultRoutes), nil
}

// Exits returns the exit nodes of the network whose device is not revoked, sorted by name (plans/24).
func Exits(ctx context.Context, q Querier, networkID string) ([]policy.Exit, error) {
	nodes, err := NodeRouting(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT e.name, coalesce(e.device_id, e.node_id) FROM exit_nodes e
		LEFT JOIN devices d ON d.id = e.device_id LEFT JOIN nodes n ON n.id = e.node_id
		WHERE e.network_id = ? AND (d.state <> 'revoked' OR (? AND n.state = 'active')) ORDER BY e.name`, networkID, nodes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []policy.Exit
	for rows.Next() {
		var e policy.Exit
		if err := rows.Scan(&e.Name, &e.HostID); err != nil {
			return nil, err
		}
		all = append(all, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	grants, err := LoadGrants(ctx, q, networkID) // plan 47 §6.2: only the accepted exit nodes of a device of a user
	if err != nil {
		return nil, err
	}
	var out []policy.Exit
	for _, e := range all {
		if grants.CarrierAllows(e.HostID, e.Name) {
			out = append(out, e)
		}
	}
	return out, nil
}

// UnsafeNetworks returns the networks of the routes of a device as a gateway, and the default routes of an exit
// node (plans/24), sorted: the unsafe networks of its operational certificate.
func UnsafeNetworks(ctx context.Context, q Querier, deviceID string) ([]netip.Prefix, error) {
	var networkID string
	if err := q.QueryRowContext(ctx, `SELECT network_id FROM devices WHERE id = ?`, deviceID).Scan(&networkID); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// Plan 47 §6.2: only the accepted roles (the same filter as Routes and Exits; else the agent renews in a loop).
	grants, err := LoadGrants(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT r.name, r.cidrs FROM routes r JOIN route_gateways g ON g.route_id = r.id
		WHERE g.device_id = ? ORDER BY r.name`, deviceID)
	if err != nil {
		return nil, err
	}
	var cidrs []string
	for rows.Next() {
		var name, c string
		if err := rows.Scan(&name, &c); err != nil {
			rows.Close()
			return nil, err
		}
		if grants.CarrierAllowsRoute(deviceID, name, strings.Split(c, "\n")) {
			cidrs = append(cidrs, c)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	exits, err := list(ctx, q, `SELECT name FROM exit_nodes WHERE device_id = ? ORDER BY name`, deviceID)
	if err != nil {
		return nil, err
	}
	for _, e := range exits {
		if grants.CarrierAllows(deviceID, e) {
			nets, err := ExitNetworks(ctx, q)
			if err != nil {
				return nil, err
			}
			out = append(out, nets...)
			break
		}
	}
	for _, c := range cidrs {
		for _, s := range strings.Split(c, "\n") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
	}
	return SortPrefixes(out), nil
}

// SortPrefixes sorts the networks (address, then length) and removes duplicates.
func SortPrefixes(ps []netip.Prefix) []netip.Prefix {
	if len(ps) == 0 {
		return nil
	}
	out := slices.Clone(ps)
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out)
}

// Policy returns the text of the policy of the network.
func Policy(ctx context.Context, q Querier, networkID string) (string, error) {
	var text string
	err := q.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, networkID).Scan(&text)
	return text, err
}

// NodeUnsafeNetworks returns the unsafe networks of the operational certificate of a server node (plan 27): the
// networks of its routes as a gateway and the default routes of an exit node, when the gate is on. Sorted.
func NodeUnsafeNetworks(ctx context.Context, q Querier, nodeID string) ([]netip.Prefix, error) {
	var networkID string
	if err := q.QueryRowContext(ctx, `SELECT network_id FROM nodes WHERE id = ?`, nodeID).Scan(&networkID); err != nil {
		return nil, err
	}
	routes, err := Routes(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, rt := range routes {
		for _, g := range rt.Gateways {
			if g.HostID == nodeID {
				out = append(out, rt.CIDRs...)
			}
		}
	}
	exits, err := Exits(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	for _, e := range exits {
		if e.HostID == nodeID {
			nets, err := ExitNetworks(ctx, q)
			if err != nil {
				return nil, err
			}
			out = append(out, nets...)
			break
		}
	}
	return SortPrefixes(out), nil
}
