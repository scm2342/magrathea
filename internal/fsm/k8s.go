package fsm

// The Kubernetes clusters (release 0.47, plan 56, ADR-0085): a cluster object with its scope, and the rules that keep
// a cluster in its place. Its name is a reserved label of the zone (§4). Its groups are destination-only: no user,
// no device outside the cluster, no node and no source of a policy rule has them (§4, §11.1). Its profile has only
// the proxies of the cluster, with strict outbound.

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/k8stoken"
	"github.com/scm2342/magrathea/internal/policy"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// featureK8sDevice: the selector device:<svc>.<ns>.<cluster> of the policy (plan 56 §7.1), only as a destination.
const featureK8sDevice = "policy/k8s-device"

// featureDocK8s: the object type k8sClusters of the network document (plan 56 §4): a node of an older release refuses
// a document, a proposer and a managed scope with it.
const featureDocK8s = "config/document-k8s"

// The limits of a cluster object.
const (
	maxK8sNamespaces = 256
	maxK8sPatterns   = 64
	maxK8sServices   = 1000
	maxK8sIssuer     = 1000
	maxK8sAudience   = 256
	k8sAudiencePart  = "magrathea:"
)

// The values of the settings of a cluster.
var (
	k8sTemplates  = []string{"{svc}.{ns}", "{ns}-{svc}", "{svc}"}
	k8sPublish    = []string{"auto", "approval"}
	k8sProxyKeys  = []string{"memory", "secret"}
	k8sAnyNSEntry = "*"
)

// validPattern accepts a name or a pattern of names of the scope: lower-case letters, digits, '-' and '*' (each
// number of characters), at most 63 characters.
func validPattern(p string) bool {
	if p == "" || len(p) > 63 {
		return false
	}
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '*') {
			return false
		}
	}
	return true
}

// matchPattern reports whether the name matches the pattern ('*': each number of characters). S-336 of
// SR-2026-12-15: the greedy match with the last star (at most len(p) × len(name) steps), not a recursion for each
// star.
func matchPattern(p, name string) bool {
	pi, ni := 0, 0
	star, mark := -1, 0 // the position of the last star in p, and of its match in name
	for ni < len(name) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ni
			pi++
		case pi < len(p) && p[pi] == name[ni]:
			pi++
			ni++
		case star >= 0:
			pi, mark = star+1, mark+1
			ni = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// matchAny reports whether a pattern of the list matches the name.
func matchAny(list []string, name string) bool {
	return slices.ContainsFunc(list, func(p string) bool { return matchPattern(p, name) })
}

// sortedUnique reports whether the list is sorted and has no duplicate.
func sortedUnique(list []string) bool {
	return slices.IsSorted(list) && len(slices.Compact(slices.Clone(list))) == len(list)
}

// splitList is the inverse of strings.Join(list, ","): nil for "".
func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// qK8sLabel: a Kubernetes cluster of the network has the name (the cluster label).
const qK8sLabel = `SELECT 1 FROM k8s_clusters WHERE network_id = ? AND name = ?`

// qPeerName: a WireGuard peer that is not ended has the name (plan 58 §2: a peer of a profile is <peer>.<zone>). The
// names of a Service and the cluster labels are never at or below it (S-456).
const qPeerName = `SELECT 1 FROM wireguard_peers WHERE network_id = ?1 AND name = ?2 AND state <> 'ended'`

// k8sLabelFree refuses a name that is the label of a Kubernetes cluster (plan 56 §4) or the name of a Service directly
// in the zone (§7.3): the logins of users, the
// names of devices and of nodes, and the label directly below the zone of an admin record. The table is empty before the
// gate of PutK8sCluster opens, so an older node has the same result.
func k8sLabelFree(ctx context.Context, q querier, networkID, what, name string) error {
	if err := k8sRecordLabelFree(ctx, q, networkID, what, name); err != nil {
		return err
	}
	var one int
	err := q.QueryRowContext(ctx, qK8sLabelReserved, networkID, name).Scan(&one)
	switch {
	case err == nil:
		return reject("%s %q is the first label of the name of a Kubernetes Service", what, name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	return nil
}

// k8sRecordLabelFree refuses the label of a cluster and a name of one label of a Service: an admin record can not be
// at or below them. An admin record can share the first label of the extra names of more labels (plan 59 §3.6).
func k8sRecordLabelFree(ctx context.Context, q querier, networkID, what, name string) error {
	var one int
	err := q.QueryRowContext(ctx, qK8sLabel, networkID, name).Scan(&one)
	switch {
	case err == nil:
		return reject("%s %q is the label of a Kubernetes cluster", what, name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	err = q.QueryRowContext(ctx, qK8sZoneName, networkID, name).Scan(&one)
	switch {
	case err == nil:
		return reject("%s %q is the name of a Kubernetes Service", what, name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	err = q.QueryRowContext(ctx, qWorkloadLabel, networkID, name).Scan(&one)
	switch {
	case err == nil:
		return reject("%s %q is the label of a workload class", what, name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	return nil
}

// qK8sGroups are the groups of the clusters of a network: the groups of their profiles and of their namespaces.
const qK8sGroups = `SELECT pg.group_id FROM profile_groups pg JOIN k8s_clusters k ON k.profile_id = pg.profile_id
		WHERE k.network_id = ?1
	UNION SELECT ng.group_id FROM k8s_namespace_groups ng JOIN k8s_clusters k ON k.id = ng.cluster_id
		WHERE k.network_id = ?1`

// qK8sGroupIDs are the groups of all clusters, without a parameter (the IDs are unique in the state).
const qK8sGroupIDs = `SELECT pg.group_id FROM profile_groups pg JOIN k8s_clusters k ON k.profile_id = pg.profile_id
	UNION SELECT group_id FROM k8s_namespace_groups`

// checkK8s checks the rules of the clusters after a change set (plan 56 §4, §11.1). A network without a cluster has
// nothing to check.
func checkK8s(ctx context.Context, a *apply, networkID string) error {
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM k8s_clusters WHERE network_id = ?`, networkID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	// The profile of a cluster: not deleted, strict outbound, no lighthouse, relay or gateway, no token, and only
	// the proxies of the cluster.
	var name string
	err := a.tx.QueryRowContext(ctx, `SELECT k.name FROM k8s_clusters k JOIN profiles p ON p.id = k.profile_id
		WHERE k.network_id = ? AND (p.deleted_ms IS NOT NULL OR p.strict_outbound = 0 OR p.lighthouse = 1 OR p.relay = 1
			OR p.gateway = 1
			OR EXISTS (SELECT 1 FROM tokens t WHERE t.profile_id = p.id AND t.revoked_ms IS NULL)
			OR EXISTS (SELECT 1 FROM devices d WHERE d.owner_profile_id = p.id AND d.state <> 'revoked'
				AND d.id NOT IN (SELECT x.device_id FROM k8s_proxies x JOIN k8s_publications b ON b.id = x.publication_id
					WHERE b.cluster_id = k.id AND x.device_id IS NOT NULL)))
		ORDER BY k.name LIMIT 1`, networkID).Scan(&name)
	switch {
	case err == nil:
		return reject("the profile of the Kubernetes cluster %s must stay: strict outbound, no lighthouse, relay or "+
			"gateway, no token, and no device that is not a proxy of the cluster", name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	// The groups of the clusters are destination-only.
	err = a.tx.QueryRowContext(ctx, `WITH k8s(group_id) AS (`+qK8sGroups+`)
		SELECT g.name FROM groups g JOIN k8s ON k8s.group_id = g.id WHERE g.idp_id IS NOT NULL
			OR EXISTS (SELECT 1 FROM user_groups x WHERE x.group_id = g.id)
			OR EXISTS (SELECT 1 FROM rule_memberships x WHERE x.group_id = g.id AND x.state <> 'rejected')
			OR EXISTS (SELECT 1 FROM node_groups x WHERE x.group_id = g.id)
			OR EXISTS (SELECT 1 FROM profile_groups x WHERE x.group_id = g.id
				AND x.profile_id NOT IN (SELECT profile_id FROM k8s_clusters WHERE network_id = ?1))
			OR EXISTS (SELECT 1 FROM device_groups x JOIN devices d ON d.id = x.device_id WHERE x.group_id = g.id
				AND d.state <> 'revoked' AND (d.owner_profile_id IS NULL
					OR d.owner_profile_id NOT IN (SELECT profile_id FROM k8s_clusters WHERE network_id = ?1)))
		ORDER BY g.name LIMIT 1`, networkID).Scan(&name)
	switch {
	case err == nil:
		return reject("the group %s is a group of a Kubernetes cluster: only its proxies have it (not a user, another "+
			"device, a node, another profile or an IdP)", name)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	return checkDestinationOnly(ctx, a, networkID, qK8sGroups, "a Kubernetes cluster")
}

// checkDestinationOnly refuses a policy rule with a group of the query (with the parameter ?1, the network) as a
// source (plan 56 §11.1, plan 73 §2): such a rule admits the devices of a cluster or of a workload class to other
// hosts.
func checkDestinationOnly(ctx context.Context, a *apply, networkID, groupsQuery, what string) error {
	groups, err := column(ctx, a.tx, `SELECT g.name FROM groups g WHERE g.id IN (`+groupsQuery+`)`, networkID)
	if err != nil || len(groups) == 0 {
		return err
	}
	var text string
	if err := a.tx.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, networkID).Scan(&text); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	p, err := policy.Parse(text)
	if err != nil {
		return nil // the policy check of the change reports it; an older policy is not checked again
	}
	for _, r := range p.Rules {
		for _, s := range r.From {
			if s.Kind == policy.KindGroup && slices.Contains(groups, s.Name) {
				return reject("policy line %d: the group %s of %s is a source (its groups are destination-only)",
					r.Line, s.Name, what)
			}
		}
	}
	return nil
}

// k8sClusterRow is a cluster object.
type k8sClusterRow struct {
	id, name, profile string
}

func loadK8sCluster(ctx context.Context, q querier, networkID, id string) (*k8sClusterRow, error) {
	k := &k8sClusterRow{id: id}
	err := q.QueryRowContext(ctx, `SELECT name, profile_id FROM k8s_clusters WHERE id = ? AND network_id = ?`, id,
		networkID).Scan(&k.name, &k.profile)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return k, err
}

// putK8sCluster is operation 97 (critical): an owner or admin makes or changes a Kubernetes cluster.
func (c *changeSet) putK8sCluster(ctx context.Context, o *raftv1.PutK8SCluster) error {
	if err := c.require(rolesAdmin, "PutK8sCluster"); err != nil {
		return err
	}
	if !ids.Valid(ids.K8sCluster, o.GetId()) {
		return reject("PutK8sCluster: cluster ID %q", o.GetId())
	}
	old, err := loadK8sCluster(ctx, c.tx, c.net.id, o.GetId())
	if err != nil {
		return err
	}
	if len(o.GetKeep()) > 0 {
		if old == nil {
			return reject("PutK8sCluster: keep needs an existing cluster")
		}
		state, err := K8sClusterOf(ctx, c.tx, o.GetId())
		if err != nil {
			return err
		}
		if o, err = k8sKeep(o, state); err != nil {
			return err
		}
	}
	if err := c.checkK8sCluster(ctx, o, old); err != nil {
		return err
	}
	jwks, zone := o.GetJwks(), strings.Join(o.GetZoneNames(), ",")
	gatewayAPI, maxNames := cmp.Or(o.GetGatewayApi(), k8sGatewayAPIOff), cmp.Or(o.GetMaxNames(), defK8sNamesCluster)
	free := strings.Join(o.GetFreeLabels(), ",")
	if old == nil {
		if err := c.exec(ctx, `INSERT INTO k8s_clusters (id, network_id, name, issuer, jwks, audience, operator,
			proxy_namespace, profile_id, name_template, zone_names, max_services, publish, proxy_keys, created_ms,
			updated_ms, gateway_api, max_names, free_labels) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
			?)`, o.GetId(), c.net.id, o.GetName(), o.GetIssuer(), jwks, o.GetAudience(), o.GetOperator(),
			o.GetProxyNamespace(), o.GetProfileId(), o.GetNameTemplate(), zone, o.GetMaxServices(), o.GetPublish(),
			o.GetProxyKeys(), c.now, c.now, gatewayAPI, maxNames, free); err != nil {
			return err
		}
	} else if err := c.exec(ctx, `UPDATE k8s_clusters SET issuer = ?, jwks = ?, audience = ?, operator = ?,
		proxy_namespace = ?, name_template = ?, zone_names = ?, max_services = ?, publish = ?, proxy_keys = ?,
		updated_ms = ?, gateway_api = ?, max_names = ?, free_labels = ? WHERE id = ?`, o.GetIssuer(), jwks,
		o.GetAudience(), o.GetOperator(), o.GetProxyNamespace(), o.GetNameTemplate(), zone, o.GetMaxServices(),
		o.GetPublish(), o.GetProxyKeys(), c.now, gatewayAPI, maxNames, free, o.GetId()); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM k8s_namespaces WHERE cluster_id = ?`, o.GetId()); err != nil {
		return err
	}
	for _, ns := range o.GetNamespaces() {
		if err := c.exec(ctx, `INSERT INTO k8s_namespaces (cluster_id, namespace, short_names, kind, zone_names,
			wildcards, identity) VALUES (?, ?, ?, ?, ?, ?, ?)`, o.GetId(), ns.GetNamespace(),
			strings.Join(ns.GetShortNames(), ","), cmp.Or(ns.GetKind(), k8sKindServices),
			strings.Join(ns.GetZoneNames(), ","), strings.Join(ns.GetWildcards(), ","),
			strings.Join(ns.GetIdentity(), ",")); err != nil {
			return err
		}
		// Plan 77 §4.6: only with the gate (checkK8sIdentity), so a node of 0.59 never sees a value.
		if len(ns.GetIdentityStrict()) > 0 {
			if err := c.exec(ctx, `UPDATE k8s_namespaces SET identity_strict = ? WHERE cluster_id = ? AND namespace = ?`,
				strings.Join(ns.GetIdentityStrict(), ","), o.GetId(), ns.GetNamespace()); err != nil {
				return err
			}
		}
		for _, g := range ns.GetGroupIds() {
			if err := c.exec(ctx, `INSERT INTO k8s_namespace_groups VALUES (?, ?, ?)`, o.GetId(), ns.GetNamespace(),
				g); err != nil {
				return err
			}
		}
	}
	c.k8sChanged = true
	return c.shrinkK8sScope(ctx, o.GetId())
}

// k8sReachWarnings are the warnings of a review (plan 56 §4): the rules of the policy that admit clients to the groups
// or the devices of a cluster, or to any (which includes the proxies).
func k8sReachWarnings(ctx context.Context, q querier, networkID string) ([]string, error) {
	type target struct{ cluster, sel string }
	var targets []target
	for _, x := range []string{
		`SELECT k.name, 'group:' || g.name FROM k8s_clusters k JOIN profile_groups pg ON pg.profile_id = k.profile_id
			JOIN groups g ON g.id = pg.group_id WHERE k.network_id = ?1`,
		`SELECT k.name, 'group:' || g.name FROM k8s_clusters k JOIN k8s_namespace_groups ng ON ng.cluster_id = k.id
			JOIN groups g ON g.id = ng.group_id WHERE k.network_id = ?1`,
		`SELECT k.name, 'device:' || x.name FROM k8s_clusters k JOIN k8s_publications p ON p.cluster_id = k.id
			JOIN k8s_proxies x ON x.publication_id = p.id WHERE k.network_id = ?1`,
		`SELECT name, 'any' FROM k8s_clusters WHERE network_id = ?1`,
	} {
		rows, err := q.QueryContext(ctx, x, networkID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var t target
			if err := rows.Scan(&t.cluster, &t.sel); err != nil {
				rows.Close()
				return nil, err
			}
			targets = append(targets, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}
	var text string
	if err := q.QueryRowContext(ctx, `SELECT text FROM policies WHERE network_id = ?`, networkID).Scan(&text); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	p, err := policy.Parse(text)
	if err != nil {
		return nil, nil
	}
	var out []string
	for _, r := range p.Rules {
		for _, to := range r.To {
			for _, t := range targets {
				if to.String() != t.sel {
					continue
				}
				var from []string
				for _, f := range r.From {
					from = append(from, f.String())
				}
				out = append(out, fmt.Sprintf("the Kubernetes cluster %s: line %d admits %s to %s", t.cluster, r.Line,
					strings.Join(from, ", "), t.sel))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// checkK8sCluster checks the fields of a PutK8sCluster (plan 56 §4, §5.1).
func (c *changeSet) checkK8sCluster(ctx context.Context, o *raftv1.PutK8SCluster, old *k8sClusterRow) error {
	if err := c.checkK8sNamesFields(ctx, o); err != nil {
		return err
	}
	switch {
	case old != nil && old.name != o.GetName():
		return reject("PutK8sCluster: the name of a cluster does not change (%s)", old.name)
	case old != nil && old.profile != o.GetProfileId():
		return reject("PutK8sCluster: the profile of a cluster does not change")
	case !validName(o.GetName()):
		return reject("PutK8sCluster: the name %q is not a DNS label", o.GetName())
	case o.GetName() == "any":
		return reject("PutK8sCluster: the name any is reserved")
	case checkText("PutK8sCluster: issuer", o.GetIssuer(), maxK8sIssuer) != nil || strings.ContainsFunc(o.GetIssuer(), isControl):
		return reject("PutK8sCluster: the issuer is empty, longer than %d bytes or has control characters", maxK8sIssuer)
	case !strings.HasPrefix(o.GetAudience(), k8sAudiencePart) || len(o.GetAudience()) == len(k8sAudiencePart) ||
		len(o.GetAudience()) > maxK8sAudience || strings.ContainsFunc(o.GetAudience(), isControl):
		return reject("PutK8sCluster: the audience must start with %q (at most %d bytes)", k8sAudiencePart, maxK8sAudience)
	case !validServiceAccount(o.GetOperator()):
		return reject("PutK8sCluster: the operator %q is not <namespace>/<ServiceAccount>", o.GetOperator())
	case !validName(o.GetProxyNamespace()):
		return reject("PutK8sCluster: the proxy namespace %q is not a DNS label", o.GetProxyNamespace())
	case !slices.Contains(k8sTemplates, o.GetNameTemplate()):
		return reject("PutK8sCluster: the name template %q (%s)", o.GetNameTemplate(), strings.Join(k8sTemplates, ", "))
	case !slices.Contains(k8sPublish, o.GetPublish()):
		return reject("PutK8sCluster: publish %q (%s)", o.GetPublish(), strings.Join(k8sPublish, ", "))
	case !slices.Contains(k8sProxyKeys, o.GetProxyKeys()):
		return reject("PutK8sCluster: proxy keys %q (%s)", o.GetProxyKeys(), strings.Join(k8sProxyKeys, ", "))
	case o.GetMaxServices() < 1 || o.GetMaxServices() > maxK8sServices:
		return reject("PutK8sCluster: at most 1 to %d Services", maxK8sServices)
	case len(o.GetZoneNames()) > maxK8sPatterns || !sortedUnique(o.GetZoneNames()) ||
		slices.ContainsFunc(o.GetZoneNames(), func(p string) bool { return !validNamePattern(p) }):
		return reject("PutK8sCluster: the zone names must be names or patterns (a-z, 0-9, '-', '*'), sorted, without "+
			"a duplicate, at most %d", maxK8sPatterns)
	}
	if _, err := k8stoken.ParseJWKS(o.GetJwks()); err != nil {
		return reject("PutK8sCluster: the keys of the cluster: %v", err)
	}
	if err := c.checkK8sNamespaces(ctx, o.GetNamespaces()); err != nil {
		return err
	}
	if err := c.checkK8sIdentity(ctx, o); err != nil {
		return err
	}
	if old == nil {
		if err := c.checkZoneLabel(ctx, "PutK8sCluster", o.GetName()); err != nil {
			return err
		}
		if err := c.mustExist(ctx, "profile", o.GetProfileId(), qProfile); err != nil {
			return prefixed("PutK8sCluster", err)
		}
		if used, err := c.exists(ctx, `SELECT 1 FROM k8s_clusters WHERE profile_id = ?`, o.GetProfileId()); err != nil {
			return err
		} else if used {
			return reject("PutK8sCluster: the profile is the profile of another cluster")
		}
	}
	return nil
}

// prefixed puts the prefix before the reason of a rejection; another error stays.
func prefixed(prefix string, err error) error {
	if r := asRejection(err); r != nil {
		return reject("%s: %s", prefix, r.reason)
	}
	return err
}

// validServiceAccount accepts <namespace>/<name> of two DNS labels.
func validServiceAccount(s string) bool {
	ns, name, ok := strings.Cut(s, "/")
	return ok && validName(ns) && validName(name)
}

// checkK8sNamespaces checks the scope: the namespaces (DNS labels, or "*"), their groups and short names.
func (c *changeSet) checkK8sNamespaces(ctx context.Context, list []*raftv1.K8SNamespace) error {
	if len(list) > maxK8sNamespaces {
		return reject("PutK8sCluster: at most %d namespaces", maxK8sNamespaces)
	}
	var names []string
	for _, ns := range list {
		n := ns.GetNamespace()
		if n != k8sAnyNSEntry && !validName(n) {
			return reject("PutK8sCluster: the namespace %q is not a DNS label or *", n)
		}
		names = append(names, n)
		if !sortedUnique(ns.GetGroupIds()) || !sortedUnique(ns.GetShortNames()) || len(ns.GetGroupIds()) > maxK8sPatterns ||
			len(ns.GetShortNames()) > maxK8sPatterns {
			return reject("PutK8sCluster: the groups and the short names of the namespace %s must be sorted, without a "+
				"duplicate, at most %d", n, maxK8sPatterns)
		}
		for _, p := range ns.GetShortNames() {
			if !validNamePattern(p) {
				return reject("PutK8sCluster: the short name %q of the namespace %s (a-z, 0-9, '-', '*')", p, n)
			}
		}
		for _, g := range ns.GetGroupIds() {
			if err := c.mustExist(ctx, "group", g, qGroup); err != nil {
				return prefixed("PutK8sCluster: the namespace "+n, err)
			}
		}
	}
	if !sortedUnique(names) {
		return reject("PutK8sCluster: the namespaces must be sorted, without a duplicate")
	}
	return nil
}

// checkZoneLabel refuses the label of a new cluster or class that is a login, the name of a device or a node, or the
// first label of an admin record (plan 56 §4, plan 73 §12). A removed login stays reserved for its user (as
// FreeLogin).
func (c *changeSet) checkZoneLabel(ctx context.Context, op, name string) error {
	for _, q := range []struct{ what, query string }{
		{"the login of a user", `SELECT 1 FROM users WHERE network_id = ?1 AND (login = ?2 OR removed_login = ?2)`},
		{"the name of a device", `SELECT 1 FROM devices WHERE network_id = ?1 AND name = ?2 AND state <> 'revoked'`},
		{"the name of a server node", `SELECT 1 FROM nodes WHERE network_id = ?1 AND name = ?2 AND state = 'active'`},
		{"the name of a WireGuard peer", qPeerName},
		{"the label of a DNS record below the zone", `SELECT 1 FROM dns_records WHERE network_id = ?1
			AND (name = ?2 OR name LIKE '%.' || ?2)`},
		{"the name of a cluster", qK8sLabel},
		{"the name of a workload class", qWorkloadLabel},
		{"the label of a name of a service", `SELECT 1 FROM service_names WHERE network_id = ?1
			AND (name = ?2 OR name LIKE '%.' || ?2)`},
	} {
		if taken, err := c.exists(ctx, q.query, c.net.id, name); err != nil {
			return err
		} else if taken {
			return reject("%s: the name %s is %s", op, name, q.what)
		}
	}
	// S-626: a class does not take a name of a Kubernetes Service (or a label above one). Only for a class: the check
	// of a cluster stays as it was (older nodes check a cluster too).
	if op == "PutWorkloadClass" {
		if taken, err := c.exists(ctx, `SELECT 1 FROM k8s_names WHERE network_id = ?1 AND (name = ?2
			OR name LIKE '%.' || ?2)`, c.net.id, name); err != nil {
			return err
		} else if taken {
			return reject("%s: the name %s is the label of a name of a Kubernetes Service", op, name)
		}
	}
	if over, err := wildcardOver(ctx, c.tx, c.net.id, name, "", false, true); err != nil {
		return err
	} else if over {
		return reject("%s: the name %s is the parent of a wildcard name, or below it", op, name)
	}
	return nil
}

// removeK8sCluster is operation 98 (high): an owner or admin removes a cluster. The profile and the groups stay.
func (c *changeSet) removeK8sCluster(ctx context.Context, o *raftv1.RemoveK8SCluster) error {
	if err := c.require(rolesAdmin, "RemoveK8sCluster"); err != nil {
		return err
	}
	k, err := loadK8sCluster(ctx, c.tx, c.net.id, o.GetClusterId())
	if err != nil {
		return err
	}
	if k == nil {
		return reject("RemoveK8sCluster: no cluster %q", o.GetClusterId())
	}
	if used, err := c.exists(ctx, `SELECT 1 FROM workload_classes WHERE k8s_cluster_id = ?`, k.id); err != nil {
		return err
	} else if used {
		return reject("RemoveK8sCluster: a workload class names the cluster %s (DR-9 of plan 73)", k.name)
	}
	pubs, err := column(ctx, c.tx, `SELECT id FROM k8s_publications WHERE cluster_id = ? ORDER BY id`, k.id)
	if err != nil {
		return err
	}
	for _, p := range pubs {
		if err := c.unpublish(ctx, p); err != nil {
			return err
		}
	}
	return c.exec(ctx, `DELETE FROM k8s_clusters WHERE id = ?`, k.id)
}

// k8sKeep returns the change o with the fields of o.keep from the cluster in the state (S-345): only the fields 3 to
// 14, each once, and each empty in o.
func k8sKeep(o, state *raftv1.PutK8SCluster) (*raftv1.PutK8SCluster, error) {
	out := proto.Clone(o).(*raftv1.PutK8SCluster)
	out.Keep = nil
	src, dst := state.ProtoReflect(), out.ProtoReflect()
	fields := dst.Descriptor().Fields()
	seen := map[string]bool{}
	for _, name := range o.GetKeep() {
		fd := fields.ByName(protoreflect.Name(name))
		switch {
		case fd == nil || fd.Number() < 3 || fd.Number() > 14 && fd.Number() < k8sNamesFieldsMin || fd.Number() > 18:
			return nil, reject("PutK8sCluster: keep %q is not a field of the cluster (issuer to proxy_keys, "+
				"gateway_api to free_labels)", name)
		case seen[name]:
			return nil, reject("PutK8sCluster: keep %q twice", name)
		case dst.Has(fd):
			return nil, reject("PutK8sCluster: keep %q and a value of it", name)
		}
		seen[name] = true
		if src.Has(fd) {
			dst.Set(fd, src.Get(fd))
		}
	}
	return out, nil
}

// K8sClusterOf returns the cluster object as the PutK8sCluster that makes it (the undo, the show and the export), or
// nil when the network has no cluster with the ID.
func K8sClusterOf(ctx context.Context, q querier, id string) (*raftv1.PutK8SCluster, error) {
	k := &raftv1.PutK8SCluster{Id: id}
	var zone, gatewayAPI, free string
	var maxNames uint32
	err := q.QueryRowContext(ctx, `SELECT name, issuer, jwks, audience, operator, proxy_namespace, profile_id,
		name_template, zone_names, max_services, publish, proxy_keys, gateway_api, max_names, free_labels FROM
		k8s_clusters WHERE id = ?`, id).Scan(&k.Name, &k.Issuer, &k.Jwks, &k.Audience, &k.Operator, &k.ProxyNamespace,
		&k.ProfileId, &k.NameTemplate, &zone, &k.MaxServices, &k.Publish, &k.ProxyKeys, &gatewayAPI, &maxNames, &free)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k.ZoneNames, k.FreeLabels = splitList(zone), splitList(free)
	// The defaults stay empty: a cluster without the fields of release 0.51 needs no gate (the undo, the export).
	if gatewayAPI == k8sGatewayAPIOn {
		k.GatewayApi = gatewayAPI
	}
	if maxNames != defK8sNamesCluster {
		k.MaxNames = maxNames
	}
	rows, err := q.QueryContext(ctx, `SELECT namespace, short_names, kind, zone_names, wildcards, identity, `+
		k8sStrictColumn("identity_strict")+` FROM k8s_namespaces WHERE cluster_id = ? ORDER BY namespace`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ns, short, kind, zn, wc, ident, strict string
		if err := rows.Scan(&ns, &short, &kind, &zn, &wc, &ident, &strict); err != nil {
			rows.Close()
			return nil, err
		}
		e := &raftv1.K8SNamespace{Namespace: ns, ShortNames: splitList(short), ZoneNames: splitList(zn),
			Wildcards: splitList(wc), Identity: splitList(ident), IdentityStrict: splitList(strict)}
		if kind != k8sKindServices {
			e.Kind = kind
		}
		k.Namespaces = append(k.Namespaces, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, ns := range k.Namespaces {
		if ns.GroupIds, err = column(ctx, q, `SELECT group_id FROM k8s_namespace_groups WHERE cluster_id = ?
			AND namespace = ? ORDER BY group_id`, id, ns.GetNamespace()); err != nil {
			return nil, err
		}
	}
	return k, nil
}
