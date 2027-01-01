package fsm

// The publications of Kubernetes Services (release 0.47, plan 56 §6, §7): the operator of a cluster publishes a
// Service inside the scope of its cluster (K8S_REQUEST, signed with the key of its node-signed session); the state
// machine makes the names of the Service and reserves the name and the address of its proxy device. The first
// enrollment of the proxy makes the device (plan 56 §5.4).

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// The limits of a publication and of a session of an operator.
const (
	maxK8sPorts      = 64
	maxK8sUID        = 128
	maxK8sSessionMs  = 3600_000 // plan 56 §5.3: a session of 1 hour
	k8sRequestFuture = 5 * 60 * 1000
)

// The conditions of a Service that a refusal names (plan 56 §9.5): the operator copies them into the Service.
const (
	condNameTooLong      = "NameTooLong"
	condNameConflict     = "NameConflict"
	condNameNotPermitted = "NameNotPermitted"
	condNamePending      = "NamePending"
	condGroupNotPerm     = "GroupNotPermitted"
	condPending          = "Pending"
)

// k8sScope is a cluster object with its scope.
type k8sScope struct {
	id, name, profile, template, publish, proxyNamespace string
	zoneNames                                            []string
	maxServices                                          int
	namespaces                                           map[string]k8sNSScope
	gatewayAPI                                           string   // plan 59 §3.4: off or on
	maxNames                                             int      // plan 59 §3.1
	freeLabels                                           []string // plan 59 §3.6
	zone                                                 string   // the DNS zone of the network
}

// tooLong reports whether the full name of a name relative to the zone (without "*.") is longer than 253 characters:
// the agent of a host refuses such a record (S-457).
func (k *k8sScope) tooLong(name string) bool {
	return len(strings.TrimPrefix(name, "*."))+1+len(k.zone) > 253
}

type k8sNSScope struct {
	groups     map[string]string // name: ID
	shortNames []string
	kind       string   // plan 59 §3.2: services, routes or controller
	zoneNames  []string // plan 59 §3.6
	wildcards  []string // plan 59 §4: the parents of wildcards below the cluster label
	identity   []string // plan 66 §4: the Services (names or patterns) whose backends get the identity of the caller
	strict     []string // plan 77 §4.6: the Services (names or patterns) with identity: strict
}

// entry returns the scope of the namespace: its own entry, else the entry "*".
func (k *k8sScope) entry(ns string) (k8sNSScope, bool) {
	if e, ok := k.namespaces[ns]; ok {
		return e, true
	}
	e, ok := k.namespaces[k8sAnyNSEntry]
	return e, ok
}

func loadK8sScope(ctx context.Context, q querier, networkID, id string) (*k8sScope, error) {
	k := &k8sScope{id: id, namespaces: map[string]k8sNSScope{}}
	var zone, free string
	err := q.QueryRowContext(ctx, `SELECT name, profile_id, name_template, publish, proxy_namespace, zone_names,
		max_services, gateway_api, max_names, free_labels FROM k8s_clusters WHERE id = ? AND network_id = ?`, id,
		networkID).Scan(&k.name, &k.profile, &k.template, &k.publish, &k.proxyNamespace, &zone, &k.maxServices,
		&k.gatewayAPI, &k.maxNames, &free)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k.zoneNames, k.freeLabels = splitList(zone), splitList(free)
	if err := q.QueryRowContext(ctx, `SELECT dns_zone FROM networks WHERE id = ?`, networkID).Scan(&k.zone); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT n.namespace, n.short_names, n.kind, n.zone_names, n.wildcards, n.identity,
		`+k8sStrictColumn("n.identity_strict")+`, coalesce(g.name, ''),
		coalesce(g.id, '')
		FROM k8s_namespaces n LEFT JOIN k8s_namespace_groups ng ON ng.cluster_id = n.cluster_id AND ng.namespace = n.namespace
		LEFT JOIN groups g ON g.id = ng.group_id WHERE n.cluster_id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ns, short, kind, zn, wc, ident, strict, gname, gid string
		if err := rows.Scan(&ns, &short, &kind, &zn, &wc, &ident, &strict, &gname, &gid); err != nil {
			return nil, err
		}
		e, ok := k.namespaces[ns]
		if !ok {
			e = k8sNSScope{groups: map[string]string{}, shortNames: splitList(short), kind: kind, zoneNames: splitList(zn),
				wildcards: splitList(wc), identity: splitList(ident), strict: splitList(strict)}
			k.namespaces[ns] = e
		}
		if gid != "" {
			e.groups[gname] = gid
		}
	}
	return k, rows.Err()
}

// templateName is the service name of the template below the cluster label (plan 56 §7.1), relative to the zone.
func (k *k8sScope) templateName(ns, svc string) string {
	return strings.NewReplacer("{svc}", svc, "{ns}", ns).Replace(k.template) + "." + k.name
}

// proxyName is the name of the device of a publication: <svc>.<ns>.<cluster> (plan 56 §7.1).
func (k *k8sScope) proxyName(ns, svc string) string { return svc + "." + ns + "." + k.name }

// k8sName is a name of a publication.
type k8sName struct {
	name, kind string
	approved   bool
}

// checkPorts checks the ports of a Service: tcp or udp, 1 to 65535, sorted, without a duplicate.
func checkPorts(list []*raftv1.K8SPort) error {
	if len(list) == 0 || len(list) > maxK8sPorts {
		return reject("PublishService: 1 to %d ports", maxK8sPorts)
	}
	for i, p := range list {
		if p.GetProtocol() != "tcp" && p.GetProtocol() != "udp" || p.GetPort() < 1 || p.GetPort() > 65535 {
			return reject("PublishService: the port %s/%d (tcp or udp, 1 to 65535)", p.GetProtocol(), p.GetPort())
		}
		if i > 0 && cmp.Or(cmp.Compare(list[i-1].GetProtocol(), p.GetProtocol()), cmp.Compare(list[i-1].GetPort(), p.GetPort())) >= 0 {
			return reject("PublishService: the ports must be sorted, without a duplicate")
		}
	}
	return nil
}

func portsText(list []*raftv1.K8SPort) string {
	var out []string
	for _, p := range list {
		out = append(out, p.GetProtocol()+"/"+strconv.Itoa(int(p.GetPort())))
	}
	return strings.Join(out, ",")
}

func validUID(s string) bool {
	return s != "" && len(s) <= maxK8sUID && !strings.ContainsFunc(s, isControl)
}

// publishService applies a publication of the cluster of the author (c.k8s), or of a proposal of the cluster that a
// person approved (c.k8s empty, approved). Outside the scope of the cluster it refuses, with the condition of plan 56
// §9.5 in the reason. Only a person approves a name directly in the zone that is not in zone_names, and each
// publication of a cluster with publish approval (plan 56 §6, §7.3).
func (c *changeSet) publishService(ctx context.Context, o *raftv1.PublishService, approved bool) error {
	if c.k8s == "" && !approved {
		return reject("PublishService: only the operator of the cluster or its approved proposal publishes a Service")
	}
	if c.k8s != "" && c.k8s != o.GetClusterId() {
		return reject("PublishService: the publication is for another cluster")
	}
	k, err := loadK8sScope(ctx, c.tx, c.net.id, o.GetClusterId())
	if err != nil {
		return err
	}
	if k == nil {
		return reject("PublishService: no cluster %q", o.GetClusterId())
	}
	ns, svc := o.GetNamespace(), o.GetService()
	switch {
	case !ids.Valid(ids.Publication, o.GetId()):
		return reject("PublishService: publication ID %q", o.GetId())
	case !validName(ns) || !validName(svc) || !validName(o.GetServiceAccount()):
		return reject("PublishService: the namespace, the Service and the ServiceAccount must be DNS labels")
	case !validUID(o.GetServiceUid()) || !validUID(o.GetServiceAccountUid()):
		return reject("PublishService: the UIDs must not be empty, longer than %d bytes or have control characters", maxK8sUID)
	case o.GetServiceAccount() != ids.K8sProxyName(o.GetId()):
		// S-333: the ServiceAccount of the proxy is the one of the operator for the publication, never another one
		// (for example the operator's).
		return reject("PublishService: the ServiceAccount of the proxy must be %s", ids.K8sProxyName(o.GetId()))
	case k.publish == "approval" && !approved:
		return reject("PublishService: %s: each publication of the cluster %s needs an approval", condPending, k.name)
	}
	if err := checkPorts(o.GetPorts()); err != nil {
		return err
	}
	if err := c.checkExtraNames(ctx, o); err != nil {
		return err
	}
	src, scope, err := k.sourceScope(o)
	if err != nil {
		return err
	}
	if len(o.GetGroups()) > maxK8sPatterns || !sortedUnique(o.GetGroups()) {
		return reject("PublishService: the groups must be sorted, without a duplicate, at most %d", maxK8sPatterns)
	}
	var groups []string
	for _, g := range o.GetGroups() {
		id, ok := scope.groups[g]
		if !ok {
			return reject("PublishService: %s: the group %s is not in the scope of the namespace %s", condGroupNotPerm, g, src)
		}
		groups = append(groups, id)
	}
	// The existing publication of the Service, and the limit of the cluster.
	var oldID, oldUID string
	err = c.tx.QueryRowContext(ctx, `SELECT id, service_uid FROM k8s_publications WHERE cluster_id = ? AND namespace = ?
		AND service = ?`, k.id, ns, svc).Scan(&oldID, &oldUID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if taken, err := c.exists(ctx, `SELECT 1 FROM k8s_publications WHERE id = ?`, o.GetId()); err != nil {
			return err
		} else if taken {
			return reject("PublishService: the publication %s is for another Service", o.GetId())
		}
		var n int
		if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM k8s_publications WHERE cluster_id = ?`, k.id).Scan(&n); err != nil {
			return err
		}
		if n >= k.maxServices {
			return reject("PublishService: the cluster %s has its maximum of %d Services", k.name, k.maxServices)
		}
		// S-342: the addresses of the revoked proxies of the cluster wait for their release; they count too.
		var waiting int
		if err := c.tx.QueryRowContext(ctx, qK8sReleasing, c.net.id, k.profile, c.now).Scan(&waiting); err != nil {
			return err
		}
		if n+waiting >= 2*k.maxServices {
			return reject("PublishService: the cluster %s has %d publications and %d addresses that wait for their "+
				"release, the maximum is two times max_services %d", k.name, n, waiting, k.maxServices)
		}
	case err != nil:
		return err
	case oldID != o.GetId():
		return reject("PublishService: the Service %s/%s has the publication %s", ns, svc, oldID)
	case oldUID != o.GetServiceUid():
		return reject("PublishService: the Service %s/%s has another UID: unpublish it first", ns, svc)
	}
	names, err := c.k8sNames(ctx, k, scope, o, approved)
	if err != nil {
		return err
	}
	var extra []k8sNameResult
	if len(o.GetNames()) > 0 {
		var own []string
		for _, n := range names {
			own = append(own, n.name)
		}
		if extra, err = c.evalExtraNames(ctx, k, o, src, approved, own); err != nil {
			return err
		}
	}
	request, err := proto.MarshalOptions{Deterministic: true}.Marshal(o)
	if err != nil {
		return err
	}
	if oldID == "" {
		if err := c.exec(ctx, `INSERT INTO k8s_publications (id, cluster_id, namespace, service, service_uid,
			service_account, service_account_uid, ports, replicas, request, created_ms, updated_ms, source_namespace)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`, o.GetId(), k.id, ns, svc, o.GetServiceUid(),
			o.GetServiceAccount(), o.GetServiceAccountUid(), portsText(o.GetPorts()), request, c.now, c.now,
			o.GetSourceNamespace()); err != nil {
			return err
		}
		if err := c.reserveProxy(ctx, k, o.GetId(), k.proxyName(ns, svc)); err != nil {
			return err
		}
	} else if err := c.exec(ctx, `UPDATE k8s_publications SET service_account = ?, service_account_uid = ?, ports = ?,
		request = ?, updated_ms = ?, source_namespace = ? WHERE id = ?`, o.GetServiceAccount(), o.GetServiceAccountUid(),
		portsText(o.GetPorts()), request, c.now, o.GetSourceNamespace(), o.GetId()); err != nil {
		return err
	}
	if err := c.setPublicationGroups(ctx, o.GetId(), groups); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM k8s_names WHERE publication_id = ?`, o.GetId()); err != nil {
		return err
	}
	for _, n := range names {
		if err := c.exec(ctx, `INSERT INTO k8s_names (network_id, name, publication_id, kind, approved) VALUES (?, ?, ?,
			?, ?)`, c.net.id, n.name, o.GetId(), n.kind, n.approved); err != nil {
			return err
		}
	}
	return c.storeExtraNames(ctx, k, o, extra, approved)
}

// k8sNames returns the names of a publication (plan 56 §7): the name of the template, the short name and the name
// directly in the zone. A name that is not free is refused (no name hides another).
func (c *changeSet) k8sNames(ctx context.Context, k *k8sScope, scope k8sNSScope, o *raftv1.PublishService,
	approved bool) ([]k8sName, error) {
	ns, svc := o.GetNamespace(), o.GetService()
	tmpl := k.templateName(ns, svc)
	if !validZone(tmpl) {
		return nil, reject("PublishService: %s: the name %s has a label of more than 63 characters", condNameTooLong, tmpl)
	}
	names := []k8sName{{name: tmpl, kind: "template"}}
	if s := o.GetShortName(); s != "" {
		switch {
		case !validName(s):
			return nil, reject("PublishService: the short name %q is not a DNS label", s)
		case !matchAny(scope.shortNames, s):
			return nil, reject("PublishService: %s: the short name %s is not in the scope of the namespace %s",
				condNameNotPermitted, s, ns)
		}
		// Plan 59 §3.6: the label of another namespace and a free label are not short names.
		if _, other := k.namespaces[s]; other && s != ns || slices.Contains(k.freeLabels, s) {
			if on, err := gateOpen(ctx, c.apply, featureK8sNames); err != nil {
				return nil, err
			} else if on {
				return nil, reject("PublishService: %s: the short name %s is not in the scope of the namespace %s",
					condNameNotPermitted, s, ns)
			}
		}
		if full := s + "." + k.name; full != tmpl {
			names = append(names, k8sName{name: full, kind: "short"})
		}
	}
	if z := o.GetZoneName(); z != "" {
		switch {
		case !validName(z):
			return nil, reject("PublishService: the zone name %q is not a DNS label", z)
		}
		// A person approved the name for this publication before: it stays approved.
		before, err := c.exists(ctx, `SELECT 1 FROM k8s_names WHERE network_id = ? AND name = ? AND publication_id = ?
			AND kind = 'zone' AND approved = 1`, c.net.id, z, o.GetId())
		if err != nil {
			return nil, err
		}
		if !matchAny(k.zoneNames, z) && !approved && !before {
			return nil, reject("PublishService: %s: the name %s directly in the zone needs an approval", condNamePending, z)
		}
		if err := k8sZoneNameFree(ctx, c.tx, c.net.id, z); err != nil {
			return nil, err
		}
		names = append(names, k8sName{name: z, kind: "zone", approved: approved || before})
	}
	for _, n := range names {
		if k.tooLong(n.name) {
			return nil, reject("PublishService: %s: the name %s is longer than 253 characters in the zone",
				condNameTooLong, n.name)
		}
		var one int
		err := c.tx.QueryRowContext(ctx, `SELECT 1 FROM k8s_names WHERE network_id = ? AND name = ? AND
			publication_id <> ?`, c.net.id, n.name, o.GetId()).Scan(&one)
		switch {
		case err == nil:
			// S-351: one reason for each refused name; it does not tell what has the name.
			return nil, reject("PublishService: %s: the name %s is not free", condNameConflict, n.name)
		case !errors.Is(err, sql.ErrNoRows):
			return nil, err
		}
		// Plan 59 §4: a wildcard of another owner covers the name.
		if over, err := wildcardOver(ctx, c.tx, c.net.id, n.name, o.GetId(), false, n.kind == "zone"); err != nil {
			return nil, err
		} else if over {
			return nil, reject("PublishService: %s: the name %s is not free", condNameConflict, n.name)
		}
	}
	return names, nil
}

// k8sZoneNameFree refuses a name directly in the zone that a device, a node, a WireGuard peer, a record, a login, a
// cluster label or a workload class has.
func k8sZoneNameFree(ctx context.Context, q querier, networkID, name string) error {
	for _, x := range []struct{ what, query string }{
		{"a device", `SELECT 1 FROM devices WHERE network_id = ?1 AND name = ?2 AND state <> 'revoked'`},
		{"a server node", `SELECT 1 FROM nodes WHERE network_id = ?1 AND name = ?2 AND state = 'active'`},
		{"a WireGuard peer", qPeerName},
		{"a DNS record", `SELECT 1 FROM dns_records WHERE network_id = ?1 AND name = ?2`},
		{"a user", `SELECT 1 FROM users WHERE network_id = ?1 AND (login = ?2 OR removed_login = ?2)`},
		{"a Kubernetes cluster", qK8sLabel},
		{"a workload class", qWorkloadLabel}, // S-626
		{"a service of a device", `SELECT 1 FROM service_names WHERE network_id = ?1 AND (name = ?2
			OR name LIKE '%.' || ?2)`},
	} {
		var one int
		err := q.QueryRowContext(ctx, x.query, networkID, name).Scan(&one)
		switch {
		case err == nil:
			// S-351: the reason does not tell what has the name (x.what is for the reader of the code).
			return reject("PublishService: %s: the name %s is not free", condNameConflict, name)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
	}
	return nil
}

// qK8sReleasing counts the addresses of the revoked proxies of a cluster (the devices without an owner user in the
// profile of the cluster) that wait for their release (S-342). A later device with the same address is a new owner.
const qK8sReleasing = `SELECT count(DISTINCT a.host_number) FROM ip_allocations a JOIN devices d ON d.network_id =
	a.network_id AND d.host_number = a.host_number WHERE a.network_id = ? AND d.owner_profile_id = ? AND
	d.owner_user_id IS NULL AND d.state = 'revoked' AND a.device_id IS NULL AND a.node_id IS NULL AND a.reuse_after_ms > ?
	AND NOT EXISTS (SELECT 1 FROM devices e WHERE e.network_id = d.network_id AND e.host_number = d.host_number AND
	e.created_ms > d.created_ms)`

// qK8sZoneName: a publication has the name directly in the zone (a name of one label).
const qK8sZoneName = `SELECT 1 FROM k8s_names WHERE network_id = ?1 AND kind IN ('zone', 'extra') AND name = ?2`

// qK8sLabelReserved: an extra name of a publication has this first label below the zone (plan 59 §3.6: the label is
// reserved as the label of an admin record; admin records can share it). An extra name below a cluster label has the
// cluster label, which is reserved too.
const qK8sLabelReserved = `SELECT 1 FROM k8s_names WHERE network_id = ?1 AND kind = 'extra' AND name LIKE '%.' || ?2`

// reserveProxy reserves the name and the lowest free address of the device of a new publication (replica 0).
func (c *changeSet) reserveProxy(ctx context.Context, k *k8sScope, pub, name string) error {
	if !validZone(name) || k.tooLong(name) {
		return reject("PublishService: %s: the device name %s has a label of more than 63 characters, or is longer "+
			"than 253 characters in the zone", condNameTooLong, name)
	}
	// Plan 59 §4: the reserved name of a proxy is a name of its publication; a wildcard of another owner covers it.
	if over, err := wildcardOver(ctx, c.tx, c.net.id, name, pub, false, false); err != nil {
		return err
	} else if over {
		return reject("PublishService: %s: the name %s is not free", condNameConflict, name)
	}
	hosts, err := freeHosts(ctx, c.tx, c.net.id, c.now, 1, "")
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return ErrPoolFull
	}
	return c.exec(ctx, `INSERT INTO k8s_proxies (publication_id, replica, network_id, name, host_number) VALUES (?, 0, ?,
		?, ?)`, pub, c.net.id, name, hosts[0])
}

// setPublicationGroups replaces the groups of a publication and of its devices.
func (c *changeSet) setPublicationGroups(ctx context.Context, pub string, groups []string) error {
	if err := c.exec(ctx, `DELETE FROM k8s_publication_groups WHERE publication_id = ?`, pub); err != nil {
		return err
	}
	for _, g := range groups {
		if err := c.exec(ctx, `INSERT INTO k8s_publication_groups VALUES (?, ?)`, pub, g); err != nil {
			return err
		}
	}
	return syncProxyGroups(ctx, c.tx, pub)
}

// syncProxyGroups gives the devices of a publication the groups of the publication.
func syncProxyGroups(ctx context.Context, tx *sql.Tx, pub string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM device_groups WHERE device_id IN (SELECT device_id FROM k8s_proxies
		WHERE publication_id = ? AND device_id IS NOT NULL)`, pub); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO device_groups (device_id, group_id) SELECT x.device_id, g.group_id
		FROM k8s_proxies x JOIN k8s_publication_groups g ON g.publication_id = x.publication_id
		WHERE x.publication_id = ? AND x.device_id IS NOT NULL`, pub)
	return err
}

// unpublish revokes the devices of a publication and removes it with its names (plan 56 §6). The addresses of the
// devices become free after their last certificate (plan 15); a reserved address without a device is free at once.
// The approvals of names that no other publication asks for go (S-455).
func (c *changeSet) unpublish(ctx context.Context, pub string) error {
	var cluster string
	if err := c.tx.QueryRowContext(ctx, `SELECT cluster_id FROM k8s_publications WHERE id = ?`, pub).Scan(&cluster); err != nil {
		return err
	}
	devices, err := column(ctx, c.tx, `SELECT device_id FROM k8s_proxies WHERE publication_id = ? AND device_id IS NOT NULL
		ORDER BY device_id`, pub)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if err := revokeDeviceRows(ctx, c.tx, d, c.now); err != nil {
			return err
		}
	}
	if err := c.exec(ctx, `DELETE FROM k8s_pending WHERE (cluster_id, namespace, service) IN (SELECT cluster_id,
		namespace, service FROM k8s_publications WHERE id = ?)`, pub); err != nil {
		return err
	}
	if err := c.exec(ctx, `DELETE FROM k8s_publications WHERE id = ?`, pub); err != nil {
		return err
	}
	return c.cleanApprovals(ctx, cluster)
}

// operatorPublish applies a PublishService of the operator (plan 56 §6, §7.3). A request that is equal to the
// applied publication changes nothing. A request that needs the approval of a person waits in k8s_pending (one for
// each Service; a newer request replaces it): with publish approval, the whole request; for a name directly in the
// zone outside zone_names, the publication applies without the name, and the request with the name waits. An owner
// or admin approves it with a change set with the same PublishService (operation 99).
func (c *changeSet) operatorPublish(ctx context.Context, o *raftv1.PublishService) error {
	k, err := loadK8sScope(ctx, c.tx, c.net.id, o.GetClusterId())
	if err != nil {
		return err
	}
	if k == nil {
		return reject("PublishService: no cluster %q", o.GetClusterId())
	}
	var applied []byte
	err = c.tx.QueryRowContext(ctx, `SELECT request FROM k8s_publications WHERE cluster_id = ? AND namespace = ?
		AND service = ?`, k.id, o.GetNamespace(), o.GetService()).Scan(&applied)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		old := &raftv1.PublishService{}
		// An equal request changes nothing; a request with extra names is checked again (plan 59 §3.7: the scope of
		// the cluster object can permit a name that waited or was refused).
		if proto.Unmarshal(applied, old) == nil && proto.Equal(old, o) && len(o.GetNames()) == 0 {
			return c.exec(ctx, `DELETE FROM k8s_pending WHERE cluster_id = ? AND namespace = ? AND service = ?`, k.id,
				o.GetNamespace(), o.GetService())
		}
	}
	reason := ""
	switch {
	case k.publish == "approval":
		reason = condPending
	case o.GetZoneName() != "" && !matchAny(k.zoneNames, o.GetZoneName()):
		if ok, err := c.exists(ctx, `SELECT 1 FROM k8s_names WHERE network_id = ? AND name = ? AND publication_id = ?
			AND kind = 'zone' AND approved = 1`, c.net.id, o.GetZoneName(), o.GetId()); err != nil {
			return err
		} else if !ok {
			reason = condNamePending
		}
	}
	if reason == "" {
		if err := c.exec(ctx, `DELETE FROM k8s_pending WHERE cluster_id = ? AND namespace = ? AND service = ?`, k.id,
			o.GetNamespace(), o.GetService()); err != nil {
			return err
		}
		return c.publishService(ctx, o, false)
	}
	// The request must be valid with the approval: it is checked in a savepoint that is then undone.
	if err := c.exec(ctx, `SAVEPOINT k8s_pending_check`); err != nil {
		return err
	}
	check := o
	if reason == condNamePending {
		// S-351: a waiting name outside zone_names is checked at the approval; a refusal now would tell the operator
		// which names exist.
		check = proto.Clone(o).(*raftv1.PublishService)
		check.ZoneName = ""
	}
	checkErr := c.publishService(ctx, check, true)
	if err := c.exec(ctx, `ROLLBACK TO k8s_pending_check`); err != nil {
		return err
	}
	if err := c.exec(ctx, `RELEASE k8s_pending_check`); err != nil {
		return err
	}
	if checkErr != nil {
		return checkErr
	}
	request, err := proto.MarshalOptions{Deterministic: true}.Marshal(o)
	if err != nil {
		return err
	}
	// S-349: at most max_services waiting requests for each cluster (a newer request of a Service replaces its own).
	var waiting int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM k8s_pending WHERE cluster_id = ? AND NOT (namespace = ?
		AND service = ?)`, k.id, o.GetNamespace(), o.GetService()).Scan(&waiting); err != nil {
		return err
	}
	if waiting >= k.maxServices {
		return reject("PublishService: the cluster %s has its maximum of %d waiting requests", k.name, k.maxServices)
	}
	if err := c.exec(ctx, `INSERT OR REPLACE INTO k8s_pending VALUES (?, ?, ?, ?, ?, ?)`, k.id, o.GetNamespace(),
		o.GetService(), request, reason, c.now); err != nil {
		return err
	}
	if reason == condNamePending { // the publication without the name
		without := proto.Clone(o).(*raftv1.PublishService)
		without.ZoneName = ""
		return c.publishService(ctx, without, false)
	}
	return nil
}

// approvePublication is operation 99 of an owner or admin: the approval of a pending request of an operator. The
// operation must be equal to the request.
func (c *changeSet) approvePublication(ctx context.Context, o *raftv1.PublishService) error {
	if err := c.require(rolesAdmin, "PublishService"); err != nil {
		return err
	}
	var raw []byte
	err := c.tx.QueryRowContext(ctx, `SELECT p.request FROM k8s_pending p JOIN k8s_clusters k ON k.id = p.cluster_id
		WHERE p.cluster_id = ? AND p.namespace = ? AND p.service = ? AND k.network_id = ?`, o.GetClusterId(),
		o.GetNamespace(), o.GetService(), c.net.id).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	pending := &raftv1.PublishService{}
	if err == nil {
		if err := proto.Unmarshal(raw, pending); err != nil {
			return err
		}
	}
	if err != nil || !proto.Equal(pending, o) {
		// Plan 59 §3.7: the names of one source namespace that wait.
		if found, err := c.approvePendingNames(ctx, o); err != nil || found {
			return err
		}
		names, err := c.exists(ctx, `SELECT 1 FROM k8s_pending_names WHERE publication_id = ?`, o.GetId())
		if err != nil {
			return err
		}
		if raw == nil && !names {
			return reject("PublishService: the operator of the cluster has no request for the Service %s/%s",
				o.GetNamespace(), o.GetService())
		}
		return reject("PublishService: the operation is not equal to the request of the operator (a newer request?)")
	}
	if err := c.publishService(ctx, o, true); err != nil {
		return err
	}
	if err := c.approvalLine(ctx, o); err != nil {
		return err
	}
	return c.exec(ctx, `DELETE FROM k8s_pending WHERE cluster_id = ? AND namespace = ? AND service = ?`,
		o.GetClusterId(), o.GetNamespace(), o.GetService())
}

// approvalLine adds the line of the review of an approval (S-343): the Service, the names, the ports, the groups and
// the ServiceAccount that the approval publishes, after the apply.
func (c *changeSet) approvalLine(ctx context.Context, o *raftv1.PublishService) error {
	var cluster string
	if err := c.tx.QueryRowContext(ctx, `SELECT name FROM k8s_clusters WHERE id = ?`, o.GetClusterId()).Scan(&cluster); err != nil {
		return err
	}
	rows, err := column(ctx, c.tx, `SELECT name || char(9) || kind || char(9) || source_kind || char(9) ||
		source_namespace || char(9) || source_object FROM k8s_names WHERE publication_id = ? ORDER BY
		CASE kind WHEN 'template' THEN 0 WHEN 'short' THEN 1 WHEN 'zone' THEN 2 ELSE 3 END, name`, o.GetId())
	if err != nil {
		return err
	}
	var names []string
	for _, r := range rows {
		f := strings.Split(r, "\t")
		name := f[0]
		switch f[1] {
		case "short":
			name += " (short name)"
		case "zone":
			name += " (directly in the zone)"
		case k8sKindExtra:
			name += " (from the " + f[2] + " " + f[3] + "/" + f[4] + ")"
		}
		names = append(names, name)
	}
	groups, err := column(ctx, c.tx, `SELECT g.name FROM k8s_publication_groups p JOIN groups g ON g.id = p.group_id
		WHERE p.publication_id = ? ORDER BY g.name`, o.GetId())
	if err != nil {
		return err
	}
	none := func(l []string) string {
		if len(l) == 0 {
			return "none"
		}
		return strings.Join(l, ", ")
	}
	c.extraWarnings = append(c.extraWarnings, fmt.Sprintf("the approval publishes the Service %s/%s (UID %s) of the "+
		"Kubernetes cluster %s: the names %s; the ports %s; the groups %s; the ServiceAccount %s (UID %s)",
		o.GetNamespace(), o.GetService(), o.GetServiceUid(), cluster, none(names), none(strings.Split(portsText(o.GetPorts()), ",")),
		none(groups), o.GetServiceAccount(), o.GetServiceAccountUid()))
	return nil
}

// unpublishService is operation 100 (high) of an owner or admin, or a request of the operator of the cluster.
func (c *changeSet) unpublishService(ctx context.Context, o *raftv1.UnpublishService) error {
	var cluster string
	err := c.tx.QueryRowContext(ctx, `SELECT p.cluster_id FROM k8s_publications p JOIN k8s_clusters k ON k.id = p.cluster_id
		WHERE p.id = ? AND k.network_id = ?`, o.GetPublicationId(), c.net.id).Scan(&cluster)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return reject("UnpublishService: no publication %q", o.GetPublicationId())
	case err != nil:
		return err
	}
	if c.k8s != "" {
		if c.k8s != cluster {
			return reject("UnpublishService: the publication is of another cluster")
		}
	} else if err := c.require(rolesAdmin, "UnpublishService"); err != nil {
		return err
	} else if err := c.exec(ctx, `DELETE FROM k8s_name_approvals WHERE cluster_id = ? AND (name, source_namespace) IN
		(SELECT name, source_namespace FROM k8s_name_results WHERE publication_id = ?)`, cluster,
		o.GetPublicationId()); err != nil {
		// S-455: the unpublish of a person withdraws the approvals of the names of the publication.
		return err
	}
	return c.unpublish(ctx, o.GetPublicationId())
}

// applyK8sRequest applies a request of the operator of a cluster (K8S_REQUEST, plan 56 §5.3, §6): the node that
// received it signs the envelope; the session of a node binds the key of the operator to the cluster.
func applyK8sRequest(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.K8SRequestCommand{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed K8sRequestCommand")
	}
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("K8S_REQUEST: time_ms not set")
	}
	if err := a.fresh(now); err != nil {
		return err
	}
	if err := a.notAhead(now); err != nil {
		return err
	}
	sess, err := VerifyK8sSession(ctx, a.tx, net.id, p.GetSession(), now)
	if err != nil {
		return err
	}
	if err := sign.VerifyAll(sign.PurposeK8sRequest, p.GetRequest(), sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: sess.GetPublicKey()}); err != nil {
		return reject("K8S_REQUEST: the signature of the request: %v", err)
	}
	r := &raftv1.K8SRequest{}
	if err := proto.Unmarshal(p.GetRequest().GetBody(), r); err != nil {
		return reject("K8S_REQUEST: malformed request")
	}
	var last int64
	if err := a.tx.QueryRowContext(ctx, `SELECT last_request_ms FROM k8s_clusters WHERE id = ?`, sess.GetClusterId()).
		Scan(&last); err != nil {
		return err
	}
	switch {
	case r.GetVersion() != 1:
		return reject("K8S_REQUEST: request version %d", r.GetVersion())
	case r.GetNetworkId() != net.id || r.GetClusterId() != sess.GetClusterId():
		return reject("K8S_REQUEST: the request is for another network or cluster than its session")
	case r.GetTimeMs() <= last:
		return reject("K8S_REQUEST: the request is not later than the last request of the cluster (a replay)")
	case r.GetTimeMs() > now+k8sRequestFuture:
		return reject("K8S_REQUEST: the time of the request is more than 5 minutes after the time of the leader")
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE k8s_clusters SET last_request_ms = ? WHERE id = ?`, r.GetTimeMs(),
		sess.GetClusterId()); err != nil {
		return err
	}
	c := &changeSet{apply: a, net: net, now: now, k8s: sess.GetClusterId()}
	switch ch := r.GetChange().(type) {
	case *raftv1.K8SRequest_Publish:
		if ch.Publish.GetClusterId() != sess.GetClusterId() {
			return reject("PublishService: the publication is for another cluster")
		}
		err = c.operatorPublish(ctx, ch.Publish)
	case *raftv1.K8SRequest_Unpublish:
		err = c.unpublishService(ctx, ch.Unpublish)
	default:
		return reject("K8S_REQUEST: no change")
	}
	if err != nil {
		return err
	}
	return checkK8s(ctx, a, net.id)
}

// VerifyK8sSession checks a session of an operator: signed by an active node (purpose k8s-session), for the network
// and a cluster of it, at most 1 hour, not expired at now. The server node checks it in the same way before the log.
func VerifyK8sSession(ctx context.Context, q querier, networkID string, s *signv1.Signed, now int64) (*signv1.K8SSession, error) {
	sess := &signv1.K8SSession{}
	if err := proto.Unmarshal(s.GetBody(), sess); err != nil {
		return nil, reject("malformed K8sSession")
	}
	var key []byte
	err := q.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ? AND network_id = ? AND state = 'active'`,
		sess.GetIssuerNodeId(), networkID).Scan(&key)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, reject("K8S_REQUEST: a session of an unknown node")
	case err != nil:
		return nil, err
	}
	if err := sign.VerifyAll(sign.PurposeK8sSession, s, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: key}); err != nil {
		return nil, reject("K8S_REQUEST: the signature of the session: %v", err)
	}
	switch {
	case sess.GetVersion() != 1:
		return nil, reject("K8S_REQUEST: session version %d", sess.GetVersion())
	case sess.GetNetworkId() != networkID:
		return nil, reject("K8S_REQUEST: the session is for another network")
	case len(sess.GetPublicKey()) != 32:
		return nil, reject("K8S_REQUEST: the key of the session is not an Ed25519 key")
	case sess.GetExpiresMs() <= now || sess.GetExpiresMs()-sess.GetIssuedMs() > maxK8sSessionMs:
		return nil, reject("K8S_REQUEST: the session is expired or longer than 1 hour")
	}
	if k, err := loadK8sCluster(ctx, q, networkID, sess.GetClusterId()); err != nil {
		return nil, err
	} else if k == nil {
		return nil, reject("K8S_REQUEST: the session is for no cluster of the network")
	}
	return sess, nil
}

// shrinkK8sScope removes what is outside the scope of the cluster after a PutK8sCluster (plan 56 §4): the
// publications of a namespace without an entry, the groups, the short names and the zone names (without an
// approval) that the scope does not permit. Another template renames the names of the template.
func (c *changeSet) shrinkK8sScope(ctx context.Context, id string) error {
	k, err := loadK8sScope(ctx, c.tx, c.net.id, id)
	if err != nil {
		return err
	}
	type pub struct {
		id, ns, svc string
		request     []byte
	}
	var pubs []pub
	rows, err := c.tx.QueryContext(ctx, `SELECT id, namespace, service, request FROM k8s_publications WHERE cluster_id = ?
		ORDER BY id`, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var p pub
		if err := rows.Scan(&p.id, &p.ns, &p.svc, &p.request); err != nil {
			rows.Close()
			return err
		}
		pubs = append(pubs, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(pubs) > k.maxServices {
		return reject("PutK8sCluster: the cluster has %d publications, more than max_services %d", len(pubs), k.maxServices)
	}
	for _, p := range pubs {
		o := &raftv1.PublishService{}
		if err := proto.Unmarshal(p.request, o); err != nil {
			return err
		}
		// Plan 59 §3.2: the namespace (or the namespace of the Gateway) is no longer in the scope, or its kind changed.
		_, scope, err := k.sourceScope(o)
		if asRejection(err) != nil {
			if err := c.unpublish(ctx, p.id); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		var keep []string
		for _, g := range scope.groups {
			keep = append(keep, g)
		}
		have, err := column(ctx, c.tx, `SELECT group_id FROM k8s_publication_groups WHERE publication_id = ? ORDER BY group_id`, p.id)
		if err != nil {
			return err
		}
		var groups []string
		for _, g := range have {
			if slices.Contains(keep, g) {
				groups = append(groups, g)
			}
		}
		if len(groups) != len(have) {
			if err := c.setPublicationGroups(ctx, p.id, groups); err != nil {
				return err
			}
		}
		if err := c.shrinkNames(ctx, k, scope, p.id, p.ns, p.svc); err != nil {
			return err
		}
		if err := c.shrinkExtraNames(ctx, k, p.id); err != nil {
			return err
		}
	}
	return nil
}

// shrinkNames removes the names of a publication outside the scope, and renames the name of the template.
func (c *changeSet) shrinkNames(ctx context.Context, k *k8sScope, scope k8sNSScope, pub, ns, svc string) error {
	rows, err := c.tx.QueryContext(ctx, `SELECT name, kind, approved FROM k8s_names WHERE publication_id = ? ORDER BY name`, pub)
	if err != nil {
		return err
	}
	var names []k8sName
	for rows.Next() {
		var n k8sName
		if err := rows.Scan(&n.name, &n.kind, &n.approved); err != nil {
			rows.Close()
			return err
		}
		names = append(names, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, n := range names {
		drop := false
		switch n.kind {
		case "template":
			tmpl := k.templateName(ns, svc)
			if tmpl == n.name {
				continue
			}
			if !validZone(tmpl) {
				return reject("PutK8sCluster: %s: the name %s of the template has a label of more than 63 characters",
					condNameTooLong, tmpl)
			}
			if taken, err := c.exists(ctx, `SELECT 1 FROM k8s_names WHERE network_id = ? AND name = ?`, c.net.id, tmpl); err != nil {
				return err
			} else if taken {
				return reject("PutK8sCluster: %s: the new name %s of the template is the name of another Service",
					condNameConflict, tmpl)
			}
			if err := c.exec(ctx, `UPDATE k8s_names SET name = ? WHERE network_id = ? AND name = ?`, tmpl, c.net.id,
				n.name); err != nil {
				return err
			}
			continue
		case "short":
			drop = !matchAny(scope.shortNames, strings.TrimSuffix(n.name, "."+k.name))
		case "zone":
			drop = !n.approved && !matchAny(k.zoneNames, n.name)
		}
		if drop {
			if err := c.exec(ctx, `DELETE FROM k8s_names WHERE network_id = ? AND name = ?`, c.net.id, n.name); err != nil {
				return err
			}
		}
	}
	return nil
}
