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

// checkK8sIdentity checks the field identity of the namespace entries of a PutK8sCluster: names or patterns as the
// short names, sorted, without a duplicate, at most maxK8sPatterns, only in an entry of the kind services, and only
// with the gate. The review of the change names the groups of each entry with the field.
func (c *changeSet) checkK8sIdentity(ctx context.Context, o *raftv1.PutK8SCluster) error {
	var entries []string
	for _, ns := range o.GetNamespaces() {
		list := ns.GetIdentity()
		if len(list) == 0 {
			continue
		}
		n := ns.GetNamespace()
		switch {
		case len(list) > maxK8sPatterns || !sortedUnique(list):
			return reject("PutK8sCluster: the identity of the namespace %s must be sorted, without a duplicate, at "+
				"most %d", n, maxK8sPatterns)
		case ns.GetKind() != "" && ns.GetKind() != k8sKindServices:
			return reject("PutK8sCluster: the identity is only for a namespace of the kind services (%s is %s)", n,
				ns.GetKind())
		}
		for _, p := range list {
			if !validPattern(p) {
				return reject("PutK8sCluster: the identity %q of the namespace %s (a-z, 0-9, '-', '*')", p, n)
			}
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
				Service: o.GetService(), Device: device, ProxyName: k.proxyName(o.GetNamespace(), o.GetService())})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b K8sIdentityPub) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// k8sIdentityCallers returns the number of callers of the proxy of each permitted publication in a compiled state,
// by publication ID (a publication without a proxy in the model has none).
func k8sIdentityCallers(ctx context.Context, q querier, pubs []K8sIdentityPub, s *compiled) (map[string]int, error) {
	out := map[string]int{}
	if !slices.ContainsFunc(pubs, func(p K8sIdentityPub) bool { return p.Device != "" }) {
		return out, nil
	}
	keys, err := statemodel.LoadCallerKeys(ctx, q) // S-530: one query, not one for each caller
	if err != nil {
		return nil, err
	}
	for _, p := range pubs {
		if p.Device == "" {
			continue
		}
		out[p.ID] = len(keys.ServiceCallers(s.model, s.out.Hosts[p.Device], p.Device, ""))
	}
	return out, nil
}

// k8sIdentityReview is the part of the review of the identity of the caller of Kubernetes publications (plan 66 §4),
// after the operations: a change that gives a publication more callers than MaxIdentityCallers is refused, and each
// namespace entry with the field identity of a changed cluster gets the review text of the services of a device, the
// groups that the namespace can select, and the number of the devices in the tables now.
func (c *changeSet) k8sIdentityReview(ctx context.Context, before, after *compiled) error {
	if any, err := c.exists(ctx, `SELECT 1 FROM k8s_namespaces WHERE identity <> ''`); err != nil || !any {
		return err
	}
	pubs, err := K8sIdentityPublications(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	now, err := k8sIdentityCallers(ctx, c.tx, pubs, after)
	if err != nil {
		return err
	}
	var was map[string]int
	for _, p := range pubs {
		if !nearIdentityLimit(now[p.ID]) { // ADR-0104 item 9: the warning at 80 % of the limit
			continue
		}
		if was == nil {
			if was, err = k8sIdentityCallers(ctx, c.tx, pubs, before); err != nil {
				return err
			}
		}
		if now[p.ID] <= was[p.ID] {
			continue
		}
		if now[p.ID] <= MaxIdentityCallers {
			c.extraWarnings = append(c.extraWarnings, identityLimitWarning(fmt.Sprintf("the Service %s/%s of the "+
				"Kubernetes cluster %s", p.Namespace, p.Service, p.Cluster), now[p.ID]))
		} else {
			return reject("the identity of the caller of the Service %s/%s of the Kubernetes cluster %s: %d callers, "+
				"more than the limit %d (make the audience smaller, or remove the Service from the field identity)",
				p.Namespace, p.Service, p.Cluster, now[p.ID], MaxIdentityCallers)
		}
	}
	var keys statemodel.CallerKeys // read at the first use (S-530)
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
				if keys == nil {
					if keys, err = statemodel.LoadCallerKeys(ctx, c.tx); err != nil {
						return err
					}
				}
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
