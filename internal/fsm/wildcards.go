package fsm

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// featureDNSWildcard is the gate of the wildcard names (plan 59 §4): a node of release 0.50 does not know them.
const featureDNSWildcard = "dns/wildcard"

// wildcardParent returns the parent of a wildcard name (*.apps.prod: apps.prod), and whether the name is a wildcard.
func wildcardParent(name string) (string, bool) { return strings.CutPrefix(name, "*.") }

// validWildcard accepts *.<parent> with a parent of one or more labels; the * is the full first label, and only
// there.
func validWildcard(name string) bool {
	p, ok := wildcardParent(name)
	return ok && len(name) <= 200 && validZone(p)
}

// The wildcards of the state with their parents (a parent is relative to the zone).
const (
	qK8sWildcards = `SELECT substr(name, 3) FROM k8s_names WHERE network_id = ?1 AND kind = 'extra' AND name LIKE '*.%'
		AND publication_id <> ?2`
	qRecordWildcards = `SELECT DISTINCT substr(name, 3) FROM dns_records WHERE network_id = ?1 AND name LIKE '*.%'`
)

// below reports whether name is below parent (not equal).
func below(name, parent string) bool { return strings.HasSuffix(name, "."+parent) }

// wildcardOver reports whether a wildcard of another owner covers the name (plan 59 §4, question 507): its parent is
// the name or above it. With subtree (a name that owns the names below it: a login, a host, a cluster label, a name of
// one label directly in the zone, the parent of a wildcard), also a parent below the name. pub is the publication
// that asks (its own wildcards do not count); admin: the name is an admin record (the wildcards of admin records do
// not count). The tables have no wildcard before the gate dns/wildcard opens, so an older node has the same result.
func wildcardOver(ctx context.Context, q querier, networkID, name, pub string, admin, subtree bool) (bool, error) {
	queries := []struct {
		query string
		args  []any
	}{{qK8sWildcards, []any{networkID, pub}}}
	if !admin {
		queries = append(queries, struct {
			query string
			args  []any
		}{qRecordWildcards, []any{networkID}})
	}
	for _, x := range queries {
		parents, err := column(ctx, q, x.query, x.args...)
		if err != nil {
			return false, err
		}
		for _, p := range parents {
			if name == p || below(name, p) || subtree && below(p, name) {
				return true, nil
			}
		}
	}
	return false, nil
}

// wildcardSubtreeTaken reports whether a name of another owner is at or below the parent of a new wildcard (plan 59
// §4): a name of another publication (also a wildcard, and the reserved name of a proxy), and for a publication the
// admin records. The hosts and the logins are labels directly below the zone: the callers refuse a parent below them.
func wildcardSubtreeTaken(ctx context.Context, q querier, networkID, parent, pub string, admin bool) (bool, error) {
	list := []struct {
		query string
		args  []any
	}{
		{`SELECT 1 FROM k8s_names WHERE network_id = ?1 AND publication_id <> ?3 AND (name = ?2 OR name LIKE '%.' || ?2)`,
			[]any{networkID, parent, pub}},
		{`SELECT 1 FROM k8s_proxies WHERE network_id = ?1 AND publication_id <> ?3 AND (name = ?2 OR name LIKE '%.' || ?2)`,
			[]any{networkID, parent, pub}},
		// Plan 61 §6: the names of the services of devices.
		{`SELECT 1 FROM service_names WHERE network_id = ?1 AND (name = ?2 OR name LIKE '%.' || ?2)`,
			[]any{networkID, parent}},
		{`SELECT 1 FROM service_identities WHERE network_id = ?1 AND removed_ms IS NULL
			AND (name = ?2 OR name LIKE '%.' || ?2)`, []any{networkID, parent}},
	}
	if !admin {
		list = append(list, struct {
			query string
			args  []any
		}{`SELECT 1 FROM dns_records WHERE network_id = ?1 AND (name = ?2 OR name LIKE '%.' || ?2)`,
			[]any{networkID, parent}})
	}
	for _, x := range list {
		var one int
		err := q.QueryRowContext(ctx, x.query, x.args...).Scan(&one)
		switch {
		case err == nil:
			return true, nil
		case !errors.Is(err, sql.ErrNoRows):
			return false, err
		}
	}
	// Another wildcard at, above or below the parent.
	if over, err := wildcardOver(ctx, q, networkID, parent, pub, admin, true); err != nil || over {
		return over, err
	}
	return searchDomainUnder(ctx, q, networkID, parent)
}

// searchDomainUnder reports whether a search domain of the client settings (dns.search, each layer) is the parent of
// a wildcard or below it: each name of one label would then resolve to the owner of the wildcard (plan 59 §4).
func searchDomainUnder(ctx context.Context, q querier, networkID, parent string) (bool, error) {
	var zone string
	if err := q.QueryRowContext(ctx, `SELECT dns_zone FROM networks WHERE id = ?`, networkID).Scan(&zone); err != nil {
		return false, err
	}
	values, err := column(ctx, q, `SELECT value FROM settings WHERE network_id = ? AND key = 'dns.search' AND value <> ''`,
		networkID)
	if err != nil {
		return false, err
	}
	full := parent + "." + zone
	for _, v := range values {
		var domains []string
		if json.Unmarshal([]byte(v), &domains) != nil {
			continue
		}
		if slices.ContainsFunc(domains, func(d string) bool {
			d = strings.TrimSuffix(d, ".")
			return d == full || below(d, full)
		}) {
			return true, nil
		}
	}
	return false, nil
}

// checkSearchDomains refuses a search domain that is the parent of a wildcard or below it (plan 59 §4).
func (c *changeSet) checkSearchDomains(ctx context.Context, value string) error {
	var domains []string
	if json.Unmarshal([]byte(value), &domains) != nil {
		return nil
	}
	var zone string
	if err := c.tx.QueryRowContext(ctx, `SELECT dns_zone FROM networks WHERE id = ?`, c.net.id).Scan(&zone); err != nil {
		return err
	}
	for _, d := range domains {
		rel, ok := strings.CutSuffix(strings.TrimSuffix(d, "."), "."+zone)
		if !ok {
			continue
		}
		over, err := wildcardOver(ctx, c.tx, c.net.id, rel, "", false, false)
		if err != nil {
			return err
		}
		if over {
			return reject("SetSetting: the search domain %s is at or below the parent of a wildcard name: each name of "+
				"one label would resolve to the wildcard", d)
		}
	}
	return nil
}

// checkWildcardParents checks the field wildcards of a namespace entry (plan 59 §4): the parents are literal names
// below the cluster label, in a free label or in the label of the own namespace.
func (c *changeSet) checkWildcardParents(ctx context.Context, o *raftv1.PutK8SCluster, ns *raftv1.K8SNamespace) error {
	w := ns.GetWildcards()
	if len(w) == 0 {
		return nil
	}
	if on, err := gateOpen(ctx, c.apply, featureDNSWildcard); err != nil {
		return err
	} else if !on {
		return reject("PutK8sCluster: the wildcards of a namespace need release 0.51 on all server nodes")
	}
	n := ns.GetNamespace()
	switch {
	case len(w) > maxK8sPatterns || !sortedUnique(w):
		return reject("PutK8sCluster: the wildcards of the namespace %s must be sorted, without a duplicate, at most %d",
			n, maxK8sPatterns)
	case ns.GetKind() == k8sKindController || n == k8sAnyNSEntry:
		return reject("PutK8sCluster: the namespace %s can not have wildcards", n)
	}
	for _, p := range w {
		c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("the namespace %s of the cluster %s can have a wildcard: "+
			"all names below %s.%s", n, o.GetName(), p, o.GetName()))
		if !validZone(p) {
			return reject("PutK8sCluster: the wildcard parent %q of the namespace %s (labels of a-z, 0-9 and '-', "+
				"no '*')", p, n)
		}
		top := p[strings.LastIndexByte(p, '.')+1:]
		if top != n && !slices.Contains(o.GetFreeLabels(), top) {
			return reject("PutK8sCluster: the wildcard parent %s of the namespace %s is not below a free label or the "+
				"label of the namespace", p, n)
		}
	}
	return nil
}

// wildcardScope is the result of a wildcard extra name (plan 59 §4): below the cluster label only a parent of the
// field wildcards of the source namespace; elsewhere in the zone always an approval; the subtree of the parent has
// no name of another owner.
func (c *changeSet) wildcardScope(ctx context.Context, k *k8sScope, e k8sNSScope, pub, sns, name string,
	approved bool) (string, string, error) {
	refused := func(reason string) (string, string, error) { return k8sRefused, reason, nil }
	if on, err := gateOpen(ctx, c.apply, featureDNSWildcard); err != nil {
		return "", "", err
	} else if !on || !validWildcard(name) {
		return refused(condNameNotPermitted)
	}
	parent, _ := wildcardParent(name)
	if rel, ok := strings.CutSuffix(parent, "."+k.name); ok {
		if !slices.Contains(e.wildcards, rel) {
			return refused(condNameNotPermitted)
		}
	} else {
		if parent == k.name {
			return refused(condNameNotPermitted) // *.<cluster>
		}
		// S-460: the approval first; the result does not tell whether a login, a device or a node has the label.
		if pending, err := c.namePending(ctx, k, name, sns, approved); err != nil || pending {
			return k8sWaiting, condNamePending, err
		}
		top := parent[strings.LastIndexByte(parent, '.')+1:]
		if owned, err := c.labelOwned(ctx, top); err != nil {
			return "", "", err
		} else if owned {
			return refused(condNameNotPermitted)
		}
		// S-461: a name of one label directly in the zone owns its label, as for a name with more labels: a name of
		// another publication, or a name of a service of a device at or above the parent.
		if taken, err := c.exists(ctx, `SELECT 1 FROM k8s_names WHERE network_id = ? AND name = ? AND
			publication_id <> ?`, c.net.id, top, pub); err != nil {
			return "", "", err
		} else if taken {
			return refused(condNameConflict)
		}
		if taken, err := serviceNameTaken(ctx, c.tx, c.net.id, parent, "", false); err != nil {
			return "", "", err
		} else if taken {
			return refused(condNameConflict)
		}
	}
	if taken, err := wildcardSubtreeTaken(ctx, c.tx, c.net.id, parent, pub, false); err != nil {
		return "", "", err
	} else if taken {
		return refused(condNameConflict) // S-351: one reason
	}
	return k8sApplied, "", nil
}

// checkRecordWildcard checks an admin record *.<parent> (plan 59 §4): only A and AAAA; not directly below the zone of
// a login, a device, a node or a cluster; the subtree has no name of a Kubernetes Service and no search domain.
func (c *changeSet) checkRecordWildcard(ctx context.Context, typ, parent, top string) error {
	if on, err := gateOpen(ctx, c.apply, featureDNSWildcard); err != nil {
		return err
	} else if !on {
		return reject("a wildcard DNS name needs release 0.51 on all server nodes")
	}
	if typ != "A" && typ != "AAAA" {
		return reject("a wildcard DNS name has only A and AAAA records")
	}
	if owned, err := c.labelOwned(ctx, top); err != nil {
		return err
	} else if owned {
		return reject("the wildcard DNS name *.%s is below a login, a device, a node, a cluster or a workload class",
			parent)
	}
	if taken, err := wildcardSubtreeTaken(ctx, c.tx, c.net.id, parent, "", true); err != nil {
		return err
	} else if taken {
		return reject("the wildcard DNS name *.%s: a name of a Kubernetes Service, another wildcard or a search domain "+
			"is at or below %s", parent, parent)
	}
	c.extraWarnings = append(c.extraWarnings, "a wildcard: all names below "+parent+" without an own record; no other "+
		"owner can have a name below "+parent)
	return nil
}
