package fsm

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// The identity of the caller for the backend of a Kubernetes publication (plan 66 §4, ADR-0097): the permission is the
// field identity of the namespace entry (only an admin sets it), the request is the annotation of the Service. The
// callers, the table and the review text are the ones of the services of a device (plan 64).

// FeatureK8sIdentity is the gate of the field identity of a namespace entry and of the table of the callers in the
// bundle of a proxy (plan 66 §4). A node of release 0.53 does not know them.
const FeatureK8sIdentity = statemodel.FeatureK8sIdentity

// MaxIdentityCallers is the limit of the rows of one caller table (plan 66 §4; plan 74 step f: of each kind, also a
// service of a device and an instance of a workload class). For a Kubernetes publication the review refuses a change
// that gives it more rows. For each kind, when the callers are more than the limit, the server nodes give no table
// and the identity waits (no cut: a cut table would give unknown to some callers by chance). A variable only for the
// tests.
var MaxIdentityCallers = 2000

// checkK8sIdentity checks the fields identity and identity_strict of the namespace entries of a PutK8sCluster: names
// or patterns as the short names, sorted, without a duplicate, at most maxK8sPatterns, only in an entry of the kind
// services, and only with the gate (identity_strict: the gate services/identity-cert and the field identity, plan 77
// §4.6). The review of the change names the groups of each entry with the field.
func (c *changeSet) checkK8sIdentity(ctx context.Context, o *raftv1.PutK8SCluster) error {
	var entries []string
	for _, ns := range o.GetNamespaces() {
		list := ns.GetIdentity()
		n := ns.GetNamespace()
		if strict := ns.GetIdentityStrict(); len(strict) > 0 {
			if len(list) == 0 {
				return reject("PutK8sCluster: identity: strict of the namespace %s needs the field identity", n)
			}
			if err := checkK8sPatterns("identity_strict", n, strict); err != nil {
				return err
			}
			if err := c.checkStrictGate(ctx, "PutK8sCluster"); err != nil {
				return err
			}
			c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("the namespace %s of the Kubernetes cluster %s, "+
				"the Services %s: %s", n, o.GetName(), strings.Join(strict, ", "), strictWarning))
		}
		if len(list) == 0 {
			continue
		}
		if ns.GetKind() != "" && ns.GetKind() != k8sKindServices {
			return reject("PutK8sCluster: the identity is only for a namespace of the kind services (%s is %s)", n,
				ns.GetKind())
		}
		if err := checkK8sPatterns("identity", n, list); err != nil {
			return err
		}
		entries = append(entries, n)
	}
	if len(entries) == 0 {
		return nil
	}
	if open, err := gateOpen(ctx, c.apply, FeatureK8sIdentity); err != nil {
		return err
	} else if !open {
		return reject("PutK8sCluster: the identity of the caller needs all server nodes with the feature %s",
			FeatureK8sIdentity)
	}
	c.k8sIdentity = append(c.k8sIdentity, o.GetId())
	return nil
}

// checkK8sPatterns checks a list of names or patterns of Services of the namespace n (the field f of the entry).
func checkK8sPatterns(f, n string, list []string) error {
	if len(list) > maxK8sPatterns || !sortedUnique(list) {
		return reject("PutK8sCluster: the %s of the namespace %s must be sorted, without a duplicate, at most %d", f, n,
			maxK8sPatterns)
	}
	for _, p := range list {
		if !validPattern(p) {
			return reject("PutK8sCluster: the %s %q of the namespace %s (a-z, 0-9, '-', '*')", f, p, n)
		}
	}
	return nil
}

// k8sStrictColumn is the column identity_strict of k8s_namespaces (col: with the alias); an empty text on the schema
// of a release before 0.60 (only the tests of before94: migration 95 adds the column).
func k8sStrictColumn(col string) string {
	if before94 {
		return "''"
	}
	return col
}

// K8sIdentityPub is a publication whose namespace entry permits the identity of the caller (plan 66 §4).
type K8sIdentityPub struct {
	ID        string
	Cluster   string // the name of the cluster
	Namespace string
	Service   string
	Device    string // the device of the proxy; empty before the first enrollment
	// ProxyName is the device name of the proxy, <service>.<namespace>.<cluster> (plan 56 §7.1): the field service of
	// the TLV 0xE0 (plan 66 §4).
	ProxyName string
	// Strict: the field identity_strict of the namespace entry matches the Service (plan 77 §4.6): the proxy always
	// gets the table of the callers.
	Strict bool
}

// K8sIdentityPublications returns the publications of the network whose namespace entry permits the identity of the
// caller: the field identity of the entry of the namespace of the Service (its own entry, else the entry "*") matches
// the name of the Service. A Service of a controller namespace has the entry of the namespace of its Gateway: it gets no
// identity (the backend is the Gateway, plan 66 §8). Sorted by publication ID.
func K8sIdentityPublications(ctx context.Context, q querier, networkID string) ([]K8sIdentityPub, error) {
	clusters, err := column(ctx, q, `SELECT id FROM k8s_clusters WHERE network_id = ? AND id IN
		(SELECT cluster_id FROM k8s_namespaces WHERE identity <> '') ORDER BY id`, networkID)
	if err != nil || len(clusters) == 0 {
		return nil, err
	}
	var out []K8sIdentityPub
	for _, id := range clusters {
		k, err := loadK8sScope(ctx, q, networkID, id)
		if err != nil || k == nil {
			return nil, err
		}
		rows, err := q.QueryContext(ctx, `SELECT p.id, p.request, coalesce(x.device_id, '') FROM k8s_publications p
			JOIN k8s_proxies x ON x.publication_id = p.id AND x.replica = 0 WHERE p.cluster_id = ? ORDER BY p.id`, id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var pub, device string
			var request []byte
			if err := rows.Scan(&pub, &request, &device); err != nil {
				rows.Close()
				return nil, err
			}
			o := &raftv1.PublishService{}
			if err := proto.Unmarshal(request, o); err != nil {
				rows.Close()
				return nil, err
			}
			src, scope, err := k.sourceScope(o)
			if err != nil || src != o.GetNamespace() || !matchAny(scope.identity, o.GetService()) {
				continue // a publication outside the scope is removed by the change that shrinks the scope
			}
			out = append(out, K8sIdentityPub{ID: pub, Cluster: k.name, Namespace: o.GetNamespace(),
				Service: o.GetService(), Device: device, ProxyName: k.proxyName(o.GetNamespace(), o.GetService()),
				Strict: matchAny(scope.strict, o.GetService())})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b K8sIdentityPub) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// k8sIdentityCallers returns the number of callers of the proxy of each permitted publication in a compiled state, by
// publication ID (a publication without a proxy in the model has none), as the server nodes count them
// (internal/server: k8sIdentities): in the mode certificate the number of the rows (plan 77 §4.3), else the table. It
// also returns the mode of each publication (statemodel.IdentityMode*).
func k8sIdentityCallers(ctx context.Context, q querier, pubs []K8sIdentityPub, s *compiled, modes *identityModes) (
	map[string]int, map[string]string, error) {
	out, mode := map[string]int{}, map[string]string{}
	if !slices.ContainsFunc(pubs, func(p K8sIdentityPub) bool { return p.Device != "" }) {
		return out, mode, nil
	}
	// S-530: one query for the features of all proxies, not one for each publication.
	rows, err := q.QueryContext(ctx, `SELECT p.device_id, p.features FROM device_postures p
		WHERE p.device_id IN (SELECT device_id FROM k8s_proxies)`)
	if err != nil {
		return nil, nil, err
	}
	features := map[string]string{}
	for rows.Next() {
		var dev, f string
		if err := rows.Scan(&dev, &f); err != nil {
			rows.Close()
			return nil, nil, err
		}
		features[dev] = f
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	for _, p := range pubs {
		if p.Device == "" {
			continue
		}
		n, m, err := modes.countMode(ctx, q, s.model, s.out.Hosts[p.Device], p.Device, "", features[p.Device], p.Strict)
		if err != nil {
			return nil, nil, err
		}
		out[p.ID], mode[p.ID] = n, m
	}
	return out, mode, nil
}

// k8sIdentityReview is the part of the review of the identity of the caller of Kubernetes publications (plan 66 §4),
// after the operations: a change that gives a publication in the mode table more callers than MaxIdentityCallers is
// refused, and each namespace entry with the field identity of a changed cluster gets the review text of the services
// of a device, the groups that the namespace can select, and the number of the devices in the tables now. Plan 77
// §4.6: in the mode certificate the count is the number of the rows, and the review only warns (as the other kinds);
// a strict publication is refused over the limit when it becomes strict or gets more callers (prior: the strict
// publications before the operations).
func (c *changeSet) k8sIdentityReview(ctx context.Context, before, after *compiled, prior identityBefore) error {
	if any, err := c.exists(ctx, `SELECT 1 FROM k8s_namespaces WHERE identity <> ''`); err != nil || !any {
		return err
	}
	pubs, err := K8sIdentityPublications(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	keys, err := statemodel.LoadCallerKeys(ctx, c.tx) // S-530: one query, not one for each caller
	if err != nil {
		return err
	}
	stateMs, err := StateTime(ctx, c.tx) // as the server nodes (the same in a preview and in the entry)
	if err != nil {
		return err
	}
	modes, err := loadIdentityModes(ctx, c.tx, c.net.id, stateMs, keys)
	if err != nil {
		return err
	}
	now, mode, err := k8sIdentityCallers(ctx, c.tx, pubs, after, modes)
	if err != nil {
		return err
	}
	var was map[string]int
	for _, p := range pubs {
		if !nearIdentityLimit(now[p.ID]) { // ADR-0104 item 9: the warning at 80 % of the limit
			continue
		}
		if was == nil {
			if was, _, err = k8sIdentityCallers(ctx, c.tx, pubs, before, modes); err != nil {
				return err
			}
		}
		what := fmt.Sprintf("the Service %s/%s of the Kubernetes cluster %s", p.Namespace, p.Service, p.Cluster)
		switch {
		case p.Strict && now[p.ID] > MaxIdentityCallers && (!prior.strict[p.ID] || now[p.ID] > was[p.ID]):
			return reject("the identity of the caller of %s: identity: strict with %d callers, more than the limit %d "+
				"(make the audience smaller, or turn identity: strict off)", what, now[p.ID], MaxIdentityCallers)
		case now[p.ID] <= was[p.ID]:
		case now[p.ID] <= MaxIdentityCallers || mode[p.ID] == statemodel.IdentityModeCertificate:
			c.extraWarnings = append(c.extraWarnings, identityLimitWarning(what, now[p.ID]))
		default:
			return reject("the identity of the caller of %s: %d callers, more than the limit %d (make the audience "+
				"smaller, or remove the Service from the field identity)", what, now[p.ID], MaxIdentityCallers)
		}
	}
	for _, id := range slices.Compact(slices.Sorted(slices.Values(c.k8sIdentity))) {
		k, err := K8sClusterOf(ctx, c.tx, id)
		if err != nil || k == nil {
			return err
		}
		for _, ns := range k.GetNamespaces() {
			if len(ns.GetIdentity()) == 0 {
				continue
			}
			groups, err := column(ctx, c.tx, `SELECT g.name FROM k8s_namespace_groups ng JOIN groups g ON g.id = ng.group_id
				WHERE ng.cluster_id = ? AND ng.namespace = ? ORDER BY g.name`, id, ns.GetNamespace())
			if err != nil {
				return err
			}
			devices, count := map[string]bool{}, 0
			for _, p := range pubs {
				if p.Cluster != k.GetName() || p.Device == "" || !k8sEntryOf(k, p.Namespace, ns.GetNamespace()) {
					continue
				}
				count++
				for _, x := range keys.ServiceCallers(after.model, after.out.Hosts[p.Device], p.Device, "") {
					if x.GetKind() == "device" {
						devices[x.GetName()] = true
					}
				}
			}
			c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("the namespace %s of the Kubernetes cluster %s gives "+
				"the identity of the caller to the backends of the Services %s: "+identityReview+"; the namespace can "+
				"select these groups: %s; now %d devices in the tables of %d publications", ns.GetNamespace(),
				k.GetName(), strings.Join(ns.GetIdentity(), ", "), "the cluster "+k.GetName(),
				"the groups of these Services", cmp.Or(strings.Join(groups, ", "), "none"), len(devices), count))
		}
	}
	return nil
}

// k8sEntryOf reports whether entry is the namespace entry of the namespace ns of the cluster k: its own entry, or the
// entry "*" when ns has no own entry.
func k8sEntryOf(k *raftv1.PutK8SCluster, ns, entry string) bool {
	if ns == entry {
		return true
	}
	if entry != k8sAnyNSEntry {
		return false
	}
	return !slices.ContainsFunc(k.GetNamespaces(), func(n *raftv1.K8SNamespace) bool { return n.GetNamespace() == ns })
}
