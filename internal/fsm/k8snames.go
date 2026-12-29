package fsm

// The extra names of a publication (release 0.51, plan 59 §3, the gate k8s/names): names from the annotation of a
// Service and from the routes of the Gateway API, each with its source. The state machine checks each name against
// the scope of its source namespace and keeps the result of each name (§3.7).

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// featureK8sNames: the extra names of a publication and the new fields of the cluster object (plan 59 §3.7). A node
// of an older release does not know the fields.
const featureK8sNames = "k8s/names"

// The limits of the extra names (plan 59 §3.1).
const (
	maxK8sNamesPerSource = 64   // of one source namespace in one publication
	maxK8sNamesRequest   = 1024 // in one request
	maxK8sNamesCluster   = 10000
	defK8sNamesCluster   = 500
	maxK8sSourceObject   = 253 + 1 + 32
)

// The kinds of a namespace entry (plan 59 §3.2) and the sources of a name (§3.1).
const (
	k8sKindServices   = "services"
	k8sKindRoutes     = "routes"
	k8sKindController = "controller"
	k8sSourceService  = "service"
	k8sSourceRoute    = "route"
)

// The results of an extra name (plan 59 §3.7), and the condition of a limit.
const (
	k8sApplied        = "applied"
	k8sWaiting        = "waiting"
	k8sRefused        = "refused"
	condLimitReached  = "LimitReached"
	k8sKindExtra      = "extra"
	k8sGatewayAPIOn   = "on"
	k8sGatewayAPIOff  = "off"
	k8sNamesFieldsMin = 16 // the first field of PutK8sCluster of release 0.51
)

var k8sKinds = []string{k8sKindServices, k8sKindRoutes, k8sKindController}

// validNamePattern accepts a pattern of names with one or more labels (plan 59 §3.6): each label is a pattern of
// validPattern.
func validNamePattern(p string) bool {
	if p == "" || len(p) > 253 {
		return false
	}
	return !slices.ContainsFunc(strings.Split(p, "."), func(l string) bool { return !validPattern(l) })
}

// matchLabels reports whether the pattern matches the name label by label: the number of the labels is equal, and
// each label of the pattern matches the label of the name (plan 59 §3.6).
func matchLabels(p, name string) bool {
	pl, nl := strings.Split(p, "."), strings.Split(name, ".")
	if len(pl) != len(nl) {
		return false
	}
	for i := range pl {
		if !matchPattern(pl[i], nl[i]) {
			return false
		}
	}
	return true
}

// matchAnyLabels reports whether a pattern of the list matches the name label by label.
func matchAnyLabels(list []string, name string) bool {
	return slices.ContainsFunc(list, func(p string) bool { return matchLabels(p, name) })
}

// usesK8sNames reports whether a cluster object has a field of release 0.51 (the gate k8s/names).
func usesK8sNames(o *raftv1.PutK8SCluster) bool {
	if o.GetGatewayApi() != "" && o.GetGatewayApi() != k8sGatewayAPIOff || o.GetMaxNames() != 0 || len(o.GetFreeLabels()) > 0 ||
		slices.ContainsFunc(o.GetZoneNames(), func(p string) bool { return strings.Contains(p, ".") }) {
		return true
	}
	for _, ns := range o.GetNamespaces() {
		if ns.GetKind() != "" && ns.GetKind() != k8sKindServices || len(ns.GetZoneNames()) > 0 || len(ns.GetWildcards()) > 0 ||
			slices.ContainsFunc(ns.GetShortNames(), func(p string) bool { return strings.Contains(p, ".") }) {
			return true
		}
	}
	return false
}

// checkK8sNamesFields checks the fields of release 0.51 of a cluster object (plan 59 §3.2, §3.4, §3.6).
func (c *changeSet) checkK8sNamesFields(ctx context.Context, o *raftv1.PutK8SCluster) error {
	if !usesK8sNames(o) {
		return nil
	}
	if on, err := gateOpen(ctx, c.apply, featureK8sNames); err != nil {
		return err
	} else if !on {
		return reject("PutK8sCluster: the Gateway API, max_names, free labels, the kinds of a namespace, the zone names " +
			"of a namespace and patterns with more labels need release 0.51 on all server nodes")
	}
	switch g := o.GetGatewayApi(); {
	case g != "" && g != k8sGatewayAPIOff && g != k8sGatewayAPIOn:
		return reject("PutK8sCluster: gateway_api %q (off, on)", g)
	case o.GetMaxNames() > maxK8sNamesCluster:
		return reject("PutK8sCluster: max_names 1 to %d", maxK8sNamesCluster)
	case len(o.GetFreeLabels()) > maxK8sPatterns || !sortedUnique(o.GetFreeLabels()):
		return reject("PutK8sCluster: the free labels must be sorted, without a duplicate, at most %d", maxK8sPatterns)
	}
	entries := map[string]bool{}
	for _, ns := range o.GetNamespaces() {
		entries[ns.GetNamespace()] = true
	}
	for _, l := range o.GetFreeLabels() {
		switch {
		case !validName(l):
			return reject("PutK8sCluster: the free label %q is not a DNS label", l)
		case entries[l]:
			// plan 59 §3.6: the label of a namespace belongs to the namespace.
			return reject("PutK8sCluster: the free label %s is the name of a namespace of the cluster", l)
		}
	}
	for _, p := range o.GetZoneNames() {
		if !validNamePattern(p) {
			return reject("PutK8sCluster: the zone name %q (labels of a-z, 0-9, '-', '*')", p)
		}
	}
	for _, ns := range o.GetNamespaces() {
		n, kind := ns.GetNamespace(), ns.GetKind()
		if err := c.checkWildcardParents(ctx, o, ns); err != nil {
			return err
		}
		switch {
		case kind != "" && !slices.Contains(k8sKinds, kind):
			return reject("PutK8sCluster: the kind %q of the namespace %s (%s)", kind, n, strings.Join(k8sKinds, ", "))
		case kind == k8sKindController && (n == k8sAnyNSEntry || len(ns.GetGroupIds()) > 0 ||
			len(ns.GetShortNames()) > 0 || len(ns.GetZoneNames()) > 0):
			return reject("PutK8sCluster: the controller namespace %s is a namespace with a name, without groups and "+
				"names (its Services have the scope of the namespace of their Gateway)", n)
		case len(ns.GetZoneNames()) > maxK8sPatterns || !sortedUnique(ns.GetZoneNames()):
			return reject("PutK8sCluster: the zone names of the namespace %s must be sorted, without a duplicate, at "+
				"most %d", n, maxK8sPatterns)
		}
		for _, l := range []struct {
			what string
			list []string
		}{{"short name", ns.GetShortNames()}, {"zone name", ns.GetZoneNames()}} {
			for _, p := range l.list {
				if !validNamePattern(p) {
					return reject("PutK8sCluster: the %s %q of the namespace %s (labels of a-z, 0-9, '-', '*')", l.what,
						p, n)
				}
			}
		}
	}
	return nil
}

// k8sNameResult is the result of an extra name.
type k8sNameResult struct {
	n              *raftv1.K8SExtraName
	result, reason string
	own            bool // a name of the template, a short name or a zone name of the same publication (S-459)
}

// checkExtraNames checks the form of the names of a request (a refusal of the whole request): the gate, the order,
// the sources. The scope of each name is in evalExtraNames.
func (c *changeSet) checkExtraNames(ctx context.Context, o *raftv1.PublishService) error {
	if len(o.GetNames()) == 0 && o.GetSourceNamespace() == "" {
		return nil
	}
	if on, err := gateOpen(ctx, c.apply, featureK8sNames); err != nil {
		return err
	} else if !on {
		return reject("PublishService: the extra names and the source namespace need release 0.51 on all server nodes")
	}
	switch {
	case len(o.GetNames()) > 0 && (o.GetShortName() != "" || o.GetZoneName() != ""):
		return reject("PublishService: a request with names has no short_name and no zone_name")
	case len(o.GetNames()) > maxK8sNamesRequest:
		return reject("PublishService: at most %d names", maxK8sNamesRequest)
	case o.GetSourceNamespace() != "" && !validName(o.GetSourceNamespace()):
		return reject("PublishService: the source namespace %q is not a DNS label", o.GetSourceNamespace())
	}
	for i, n := range o.GetNames() {
		switch {
		case i > 0 && o.GetNames()[i-1].GetName() >= n.GetName():
			return reject("PublishService: the names must be sorted, without a duplicate")
		case n.GetName() == "" || len(n.GetName()) > 253 || strings.ContainsFunc(n.GetName(), func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '*')
		}):
			return reject("PublishService: the name %q (lower case, relative to the zone)", n.GetName())
		case n.GetSourceKind() != k8sSourceService && n.GetSourceKind() != k8sSourceRoute:
			return reject("PublishService: the source of the name %s (service or route)", n.GetName())
		case !validName(n.GetSourceNamespace()):
			return reject("PublishService: the source namespace of the name %s is not a DNS label", n.GetName())
		case n.GetSourceObject() == "" || len(n.GetSourceObject()) > maxK8sSourceObject ||
			strings.ContainsFunc(n.GetSourceObject(), isControl):
			return reject("PublishService: the source object of the name %s", n.GetName())
		}
	}
	return nil
}

// sourceScope returns the effective source namespace of a publication and the scope of its names and groups (plan 59
// §3.2): the namespace of the Service, or for a controller namespace the namespace of the Gateway.
func (k *k8sScope) sourceScope(o *raftv1.PublishService) (string, k8sNSScope, error) {
	ns := o.GetNamespace()
	if slices.Contains(k.freeLabels, ns) {
		return "", k8sNSScope{}, reject("PublishService: %s: the namespace %s has the name of a free label of the "+
			"cluster %s", condNameNotPermitted, ns, k.name)
	}
	e, ok := k.entry(ns)
	if !ok {
		return "", k8sNSScope{}, reject("PublishService: the namespace %s is not in the scope of the cluster %s", ns, k.name)
	}
	switch e.kind {
	case k8sKindRoutes:
		return "", k8sNSScope{}, reject("PublishService: the namespace %s only gives the names of its routes", ns)
	case k8sKindController:
		src := o.GetSourceNamespace()
		if src == "" || src == ns {
			return "", k8sNSScope{}, reject("PublishService: GatewayRequired: a Service of the controller namespace %s "+
				"needs the namespace of its Gateway", ns)
		}
		se, ok := k.entry(src)
		if !ok || se.kind != k8sKindServices || slices.Contains(k.freeLabels, src) {
			return "", k8sNSScope{}, reject("PublishService: the namespace %s of the Gateway is not a namespace of "+
				"the kind services of the cluster %s", src, k.name)
		}
		return src, se, nil
	}
	if src := o.GetSourceNamespace(); src != "" && src != ns {
		return "", k8sNSScope{}, reject("PublishService: only a Service of a controller namespace has another source namespace")
	}
	return ns, e, nil
}

// evalExtraNames returns the result of each extra name of a request (plan 59 §3.6, §3.7). approved: a person approved
// the whole request (publish approval). Only a name that the publication had (keep) or a new name in the order of the
// alphabet gets a place below a limit. own: the other names of the publication (the template, the short name, the
// zone name); an extra name that is one of them is applied without a row of its own (S-459).
func (c *changeSet) evalExtraNames(ctx context.Context, k *k8sScope, o *raftv1.PublishService, src string,
	approved bool, own []string) ([]k8sNameResult, error) {
	had, err := column(ctx, c.tx, `SELECT name FROM k8s_names WHERE publication_id = ? AND kind = 'extra'`, o.GetId())
	if err != nil {
		return nil, err
	}
	var used int // the extra names of the other publications of the cluster
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM k8s_names n JOIN k8s_publications p ON p.id =
		n.publication_id WHERE p.cluster_id = ? AND n.kind = 'extra' AND n.publication_id <> ?`, k.id,
		o.GetId()).Scan(&used); err != nil {
		return nil, err
	}
	order := slices.Clone(o.GetNames())
	slices.SortStableFunc(order, func(a, b *raftv1.K8SExtraName) int {
		ha, hb := slices.Contains(had, a.GetName()), slices.Contains(had, b.GetName())
		switch {
		case ha && !hb:
			return -1
		case hb && !ha:
			return 1
		}
		return strings.Compare(a.GetName(), b.GetName())
	})
	results := map[string]k8sNameResult{}
	perSource := map[string]int{}
	applied := 0
	for _, n := range order {
		if slices.Contains(own, n.GetName()) {
			results[n.GetName()] = k8sNameResult{n: n, result: k8sApplied, own: true}
			continue
		}
		result, reason, err := c.extraNameScope(ctx, k, o, src, n, approved)
		if err != nil {
			return nil, err
		}
		if result == k8sApplied {
			switch {
			case perSource[n.GetSourceNamespace()] >= maxK8sNamesPerSource || used+applied >= k.maxNames:
				result, reason = k8sRefused, condLimitReached
			default:
				perSource[n.GetSourceNamespace()]++
				applied++
			}
		}
		results[n.GetName()] = k8sNameResult{n: n, result: result, reason: reason}
	}
	out := make([]k8sNameResult, 0, len(results))
	for _, n := range o.GetNames() {
		out = append(out, results[n.GetName()])
	}
	return out, nil
}

// extraNameScope returns the result of one name without the limits: applied, waiting (an approval) or refused.
func (c *changeSet) extraNameScope(ctx context.Context, k *k8sScope, o *raftv1.PublishService, src string,
	n *raftv1.K8SExtraName, approved bool) (string, string, error) {
	name, sns := n.GetName(), n.GetSourceNamespace()
	refused := func(reason string) (string, string, error) { return k8sRefused, reason, nil }
	wildcard := strings.HasPrefix(name, "*.")
	switch {
	case strings.Contains(strings.TrimPrefix(name, "*."), "*"):
		return refused(condNameNotPermitted)
	case !validZone(strings.TrimPrefix(name, "*.")):
		if slices.ContainsFunc(strings.Split(name, "."), func(l string) bool { return len(l) > 63 }) {
			return refused(condNameTooLong)
		}
		return refused(condNameNotPermitted)
	case k.tooLong(name):
		return refused(condNameTooLong)
	case n.GetSourceKind() == k8sSourceRoute && k.gatewayAPI != k8sGatewayAPIOn:
		return refused(condNameNotPermitted)
	case n.GetSourceKind() == k8sSourceService && sns != src:
		return refused(condNameNotPermitted)
	}
	e, ok := k.entry(sns)
	if !ok || e.kind == k8sKindController || slices.Contains(k.freeLabels, sns) {
		return refused(condNameNotPermitted)
	}
	if name == k.name {
		return refused(condNameNotPermitted)
	}
	if wildcard {
		return c.wildcardScope(ctx, k, e, o.GetId(), sns, name, approved)
	}
	if rel, below := strings.CutSuffix(name, "."+k.name); below {
		// The name space below the cluster label (plan 59 §3.6, question 512).
		labels := strings.Split(rel, ".")
		top := labels[len(labels)-1]
		_, nsLabel := k.namespaces[top]
		var permitted bool
		switch {
		case nsLabel && top != k8sAnyNSEntry:
			permitted = top == sns && matchAnyLabels(e.shortNames, rel)
		case slices.Contains(k.freeLabels, top):
			permitted = matchAnyLabels(e.shortNames, rel)
		default:
			permitted = len(labels) == 1 && matchAnyLabels(e.shortNames, rel)
		}
		if !permitted {
			return refused(condNameNotPermitted)
		}
	} else {
		// S-460: a name without a pattern and without an approval waits before the checks of the owners, so that the
		// result does not tell whether a login, a device or a node has the name. The checks run at the approval.
		if !matchAnyLabels(slices.Concat(e.zoneNames, k.zoneNames), name) {
			if pending, err := c.namePending(ctx, k, name, sns, approved); err != nil || pending {
				return k8sWaiting, condNamePending, err
			}
		}
		// The names elsewhere in the zone: never below a login, a device, a node or another cluster.
		labels := strings.Split(name, ".")
		top := labels[len(labels)-1]
		if owned, err := c.labelOwned(ctx, top); err != nil {
			return "", "", err
		} else if owned {
			return refused(condNameNotPermitted)
		}
		if len(labels) == 1 {
			// A name of one label owns its label: no admin record and no name of another publication below it.
			if taken, err := c.exists(ctx, `SELECT 1 FROM dns_records WHERE network_id = ?1 AND name LIKE '%.' || ?2
				UNION ALL SELECT 1 FROM k8s_names WHERE network_id = ?1 AND name LIKE '%.' || ?2 AND
				publication_id <> ?3`, c.net.id, name, o.GetId()); err != nil {
				return "", "", err
			} else if taken {
				return refused(condNameConflict)
			}
		}
		if len(labels) > 1 {
			// The first label below the zone is free or a label of admin records; a name directly in the zone of
			// another publication owns it.
			if taken, err := c.exists(ctx, `SELECT 1 FROM k8s_names WHERE network_id = ? AND name = ? AND
				publication_id <> ?`, c.net.id, top, o.GetId()); err != nil {
				return "", "", err
			} else if taken {
				return refused(condNameConflict)
			}
		}
	}
	if taken, err := c.k8sNameTaken(ctx, o.GetId(), name); err != nil {
		return "", "", err
	} else if taken {
		// S-351: one reason; it does not tell what has the name.
		return refused(condNameConflict)
	}
	return k8sApplied, "", nil
}

// namePending reports whether a name elsewhere in the zone waits for an approval: the request is not approved, and
// no approval of the name from the source namespace exists.
func (c *changeSet) namePending(ctx context.Context, k *k8sScope, name, sns string, approved bool) (bool, error) {
	if approved {
		return false, nil
	}
	ok, err := c.exists(ctx, `SELECT 1 FROM k8s_name_approvals WHERE cluster_id = ? AND name = ? AND
		source_namespace = ?`, k.id, name, sns)
	return !ok, err
}

// labelOwned reports whether a label directly below the zone belongs to a login (also a removed one), a device, a
// node, a WireGuard peer (S-456), a cluster (plan 59 §3.6) or a workload class (S-626): no extra name is at or below
// it.
func (c *changeSet) labelOwned(ctx context.Context, top string) (bool, error) {
	for _, q := range []string{
		`SELECT 1 FROM users WHERE network_id = ?1 AND (login = ?2 OR removed_login = ?2)`,
		`SELECT 1 FROM devices WHERE network_id = ?1 AND name = ?2 AND state <> 'revoked'`,
		`SELECT 1 FROM nodes WHERE network_id = ?1 AND name = ?2 AND state = 'active'`,
		qPeerName,
		qK8sLabel,
		qWorkloadLabel, // S-626
	} {
		if ok, err := c.exists(ctx, q, c.net.id, top); err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

// k8sNameTaken reports whether another owner has the name: a name of another publication, the reserved name of
// another proxy, a device, a node, a WireGuard peer, an admin record or a workload class.
func (c *changeSet) k8sNameTaken(ctx context.Context, pub, name string) (bool, error) {
	for _, q := range []struct {
		query string
		args  []any
	}{
		{`SELECT 1 FROM k8s_names WHERE network_id = ? AND name = ? AND publication_id <> ?`, []any{c.net.id, name, pub}},
		{`SELECT 1 FROM k8s_proxies WHERE network_id = ? AND name = ? AND publication_id <> ?`, []any{c.net.id, name, pub}},
		{`SELECT 1 FROM devices d WHERE d.network_id = ? AND d.name = ? AND d.state <> 'revoked' AND d.id NOT IN
			(SELECT x.device_id FROM k8s_proxies x WHERE x.publication_id = ? AND x.device_id IS NOT NULL)`,
			[]any{c.net.id, name, pub}},
		{`SELECT 1 FROM nodes WHERE network_id = ? AND name = ? AND state = 'active'`, []any{c.net.id, name}},
		{qPeerName, []any{c.net.id, name}},
		{`SELECT 1 FROM dns_records WHERE network_id = ? AND name = ?`, []any{c.net.id, name}},
		{qWorkloadLabel, []any{c.net.id, name}}, // S-626
	} {
		if ok, err := c.exists(ctx, q.query, q.args...); err != nil || ok {
			return ok, err
		}
	}
	// Plan 61 §6: a name of a service of a device.
	if taken, err := serviceNameTaken(ctx, c.tx, c.net.id, name, "", !strings.Contains(name, ".")); err != nil || taken {
		return taken, err
	}
	// Plan 59 §4: a wildcard of another owner covers the name; a name of one label directly in the zone owns the
	// names below it.
	return wildcardOver(ctx, c.tx, c.net.id, name, pub, false, !strings.Contains(name, "."))
}

// storeExtraNames writes the applied names, the results and the waiting requests of a publication (plan 59 §3.7).
// The caller removed the old names of the publication.
func (c *changeSet) storeExtraNames(ctx context.Context, k *k8sScope, o *raftv1.PublishService,
	results []k8sNameResult, approved bool) error {
	for _, q := range []string{`DELETE FROM k8s_name_results WHERE publication_id = ?`,
		`DELETE FROM k8s_pending_names WHERE publication_id = ?`} {
		if err := c.exec(ctx, q, o.GetId()); err != nil {
			return err
		}
	}
	waiting := map[string][]*raftv1.K8SExtraName{}
	for _, r := range results {
		n := r.n
		if err := c.exec(ctx, `INSERT INTO k8s_name_results VALUES (?, ?, ?, ?, ?, ?, ?)`, o.GetId(), n.GetName(),
			n.GetSourceKind(), n.GetSourceNamespace(), n.GetSourceObject(), r.result, r.reason); err != nil {
			return err
		}
		switch {
		case r.own:
		case r.result == k8sApplied:
			if err := c.exec(ctx, `INSERT INTO k8s_names VALUES (?, ?, ?, 'extra', ?, ?, ?, ?)`, c.net.id, n.GetName(),
				o.GetId(), approved, n.GetSourceKind(), n.GetSourceNamespace(), n.GetSourceObject()); err != nil {
				return err
			}
			if approved && !matchAnyLabels(k.zoneNames, n.GetName()) {
				if err := c.exec(ctx, `INSERT OR IGNORE INTO k8s_name_approvals VALUES (?, ?, ?, ?)`, k.id,
					n.GetName(), n.GetSourceNamespace(), c.now); err != nil {
					return err
				}
			}
		case r.result == k8sWaiting:
			waiting[n.GetSourceNamespace()] = append(waiting[n.GetSourceNamespace()], n)
		}
	}
	for sns, names := range waiting {
		req := proto.Clone(o).(*raftv1.PublishService)
		req.Names = names
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
		if err != nil {
			return err
		}
		if err := c.exec(ctx, `INSERT INTO k8s_pending_names VALUES (?, ?, ?, ?)`, o.GetId(), sns, raw, c.now); err != nil {
			return err
		}
	}
	return c.cleanApprovals(ctx, k.id)
}

// cleanApprovals removes each approval of a cluster that no publication of the cluster asks for (plan 59 §3.7): no
// result row has the name from its source namespace, or each such row is refused because the name is outside the
// scope (S-455). Each change that removes result rows or refuses a name calls it.
func (c *changeSet) cleanApprovals(ctx context.Context, cluster string) error {
	return c.exec(ctx, `DELETE FROM k8s_name_approvals WHERE cluster_id = ?1 AND NOT EXISTS (SELECT 1 FROM
		k8s_name_results r JOIN k8s_publications p ON p.id = r.publication_id WHERE p.cluster_id = ?1 AND
		r.name = k8s_name_approvals.name AND r.source_namespace = k8s_name_approvals.source_namespace AND
		NOT (r.result = 'refused' AND r.reason = ?2))`, cluster, condNameNotPermitted)
}

// approvePendingNames is operation 99 for the names of one source namespace that wait (plan 59 §3.7): it records an
// approval for each name and applies the last request of the operator again. found is false when no waiting request
// is equal to o.
func (c *changeSet) approvePendingNames(ctx context.Context, o *raftv1.PublishService) (bool, error) {
	if len(o.GetNames()) == 0 {
		return false, nil
	}
	var raw, last []byte
	err := c.tx.QueryRowContext(ctx, `SELECT w.request, p.request FROM k8s_pending_names w JOIN k8s_publications p
		ON p.id = w.publication_id JOIN k8s_clusters k ON k.id = p.cluster_id WHERE w.publication_id = ? AND
		w.source_namespace = ? AND p.cluster_id = ? AND k.network_id = ?`, o.GetId(),
		o.GetNames()[0].GetSourceNamespace(), o.GetClusterId(), c.net.id).Scan(&raw, &last)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	}
	pending := &raftv1.PublishService{}
	if err := proto.Unmarshal(raw, pending); err != nil {
		return false, err
	}
	if !proto.Equal(pending, o) {
		return false, nil
	}
	for _, n := range o.GetNames() {
		if err := c.exec(ctx, `INSERT OR IGNORE INTO k8s_name_approvals VALUES (?, ?, ?, ?)`, o.GetClusterId(),
			n.GetName(), n.GetSourceNamespace(), c.now); err != nil {
			return false, err
		}
	}
	req := &raftv1.PublishService{}
	if err := proto.Unmarshal(last, req); err != nil {
		return false, err
	}
	// The last request of the operator again, as the operator: the approvals decide the waiting names.
	author := c.k8s
	c.k8s = req.GetClusterId()
	err = c.publishService(ctx, req, false)
	c.k8s = author
	if err != nil {
		return false, err
	}
	return true, c.approvalLine(ctx, req)
}

// shrinkExtraNames removes the applied extra names of a publication that its scope now refuses (plan 59 §3.7): no
// approval, no new name.
func (c *changeSet) shrinkExtraNames(ctx context.Context, k *k8sScope, pub string) error {
	var raw []byte
	if err := c.tx.QueryRowContext(ctx, `SELECT request FROM k8s_publications WHERE id = ?`, pub).Scan(&raw); err != nil {
		return err
	}
	o := &raftv1.PublishService{}
	if err := proto.Unmarshal(raw, o); err != nil {
		return err
	}
	if len(o.GetNames()) == 0 {
		return nil
	}
	src, _, err := k.sourceScope(o)
	if err != nil {
		return c.unpublish(ctx, pub)
	}
	own, err := column(ctx, c.tx, `SELECT name FROM k8s_names WHERE publication_id = ? AND kind <> 'extra'`, pub)
	if err != nil {
		return err
	}
	results, err := c.evalExtraNames(ctx, k, o, src, false, own)
	if err != nil {
		return err
	}
	for _, r := range results {
		var old string
		err := c.tx.QueryRowContext(ctx, `SELECT result FROM k8s_name_results WHERE publication_id = ? AND name = ?`,
			pub, r.n.GetName()).Scan(&old)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (old != k8sApplied || r.result == k8sApplied) {
			continue
		}
		if err != nil {
			return err
		}
		if err := c.exec(ctx, `DELETE FROM k8s_names WHERE publication_id = ? AND name = ? AND kind = 'extra'`, pub,
			r.n.GetName()); err != nil {
			return err
		}
		if err := c.exec(ctx, `UPDATE k8s_name_results SET result = ?, reason = ? WHERE publication_id = ? AND name = ?`,
			r.result, r.reason, pub, r.n.GetName()); err != nil {
			return err
		}
	}
	return c.cleanApprovals(ctx, k.id)
}
