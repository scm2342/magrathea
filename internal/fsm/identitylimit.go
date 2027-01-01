package fsm

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// The warning of the review for the limit of the identity of the caller (ADR-0104 item 9): a change set that brings a
// service identity, a Kubernetes publication or a workload class to 80 % of MaxIdentityCallers or more gets a warning.
// Over the limit, the server nodes send no table, and the backends get the kind unknown for each caller. For a
// Kubernetes publication the review refuses a change over the limit (k8sIdentityReview); the other kinds only get the
// warning, because new devices alone can also bring an identity over the limit. Plan 77 §4.3, §4.6: in the mode
// certificate the count is the number of the rows (the callers with a reduction, the server nodes, the unmanaged
// devices, the gateways); the review refuses a change set that brings a strict service over the limit.

// nearIdentityLimit reports whether n callers are 80 % of the limit or more.
func nearIdentityLimit(n int) bool { return n > 0 && n*5 >= MaxIdentityCallers*4 }

// identityLimitWarning is the warning for n callers of the identity of the caller of what (for example "the workload
// class app"): near the limit or over it.
func identityLimitWarning(what string, n int) string {
	if n > MaxIdentityCallers {
		return fmt.Sprintf("the identity of the caller of %s: %d callers, more than the limit %d: the host gets no "+
			"table, and each caller is unknown (make the audience smaller, or turn the option identity off)", what, n,
			MaxIdentityCallers)
	}
	return fmt.Sprintf("the identity of the caller of %s: %d callers, %d %% of the limit %d (with more callers, the "+
		"host gets no table, and each caller is unknown)", what, n, n*100/MaxIdentityCallers, MaxIdentityCallers)
}

// identityCount is the number of the callers of one service identity or workload class in a compiled state (in the
// mode certificate: the number of the rows).
type identityCount struct {
	id, what string
	n        int
	strict   bool // identity: strict (plan 77 §4.6)
}

// identityBefore are the identities of the caller before the operations of a change set: the service identities and
// the workload classes whose option permits the identity (an identity that was off had no callers), and the strict
// service identities, workload classes and Kubernetes publications (plan 77 §4.6).
type identityBefore struct {
	permitted, strict map[string]bool
}

// identitiesPermitted returns the identities of the caller before the operations of a change set.
func identitiesPermitted(ctx context.Context, q querier, networkID string) (identityBefore, error) {
	out := identityBefore{permitted: map[string]bool{}, strict: map[string]bool{}}
	list, err := column(ctx, q, `SELECT i.id FROM service_identities i JOIN services s ON s.id = i.service_id
		WHERE i.network_id = ?1 AND i.removed_ms IS NULL AND `+statemodel.ServiceIdentityPermittedSQL+`
		UNION SELECT id FROM workload_classes WHERE network_id = ?1 AND identity = 1`, networkID)
	if err != nil {
		return out, err
	}
	for _, id := range list {
		out.permitted[id] = true
	}
	if list, err = column(ctx, q, `SELECT i.id FROM service_identities i JOIN services s ON s.id = i.service_id
		WHERE i.network_id = ?1 AND i.removed_ms IS NULL AND `+strictSQL()+`
		UNION SELECT id FROM workload_classes WHERE network_id = ?1 AND identity = 1 AND `+
		workloadStrictColumn("identity_strict")+` = 1`, networkID); err != nil {
		return out, err
	}
	for _, id := range list {
		out.strict[id] = true
	}
	var k8sStrict bool
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM k8s_namespaces WHERE `+
		k8sStrictColumn("identity_strict")+` <> ''`).Scan(&k8sStrict); err != nil || !k8sStrict {
		return out, err
	}
	pubs, err := K8sIdentityPublications(ctx, q, networkID)
	if err != nil {
		return out, err
	}
	for _, p := range pubs {
		if p.Strict {
			out.strict[p.ID] = true
		}
	}
	return out, nil
}

// workloadStrictColumn is the column identity_strict of workload_classes (col: with the alias); 0 on the schema of a
// release before 0.60 (only the tests of before94: migration 95 adds the column).
func workloadStrictColumn(col string) string {
	if before94 {
		return "0"
	}
	return col
}

// strictSQL is statemodel.ServiceIdentityStrictSQL; 0 on the schema of a release before 0.60 (only the tests of
// before94: migration 95 adds the columns).
func strictSQL() string {
	if before94 {
		return "0"
	}
	return statemodel.ServiceIdentityStrictSQL
}

// identityModes is the data of the mode of the identity of the caller in a review (plan 77 §4.3): the gate, the end of
// the warm-up, the time of the state, and the rows (read at the first use).
type identityModes struct {
	gate            bool
	certFrom, nowMs int64
	networkID, zone string
	data            *statemodel.IdentityData
	keys            statemodel.CallerKeys
}

// loadIdentityModes reads the gate and the end of the warm-up of the network; nowMs is the time of the state.
func loadIdentityModes(ctx context.Context, q querier, networkID string, nowMs int64, keys statemodel.CallerKeys) (
	*identityModes, error) {
	m := &identityModes{nowMs: nowMs, networkID: networkID, keys: keys}
	if before94 {
		return m, nil
	}
	if err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`,
		featureIdentityCert).Scan(&m.gate); err != nil {
		return nil, err
	}
	if !m.gate {
		return m, nil
	}
	if err := q.QueryRowContext(ctx, `SELECT dns_zone FROM networks WHERE id = ?`, networkID).Scan(&m.zone); err != nil {
		return nil, err
	}
	var err error
	m.certFrom, err = IdentityCertFrom(ctx, q, networkID)
	return m, err
}

// count returns the number of the callers of the service of hc in its mode: the rows in the mode certificate, else
// the table of today.
func (m *identityModes) count(ctx context.Context, q querier, model *policy.Model, hc *policy.HostConfig, self,
	only, features string, strict bool) (int, error) {
	n, _, err := m.countMode(ctx, q, model, hc, self, only, features, strict)
	return n, err
}

// countMode is count with the mode (statemodel.IdentityMode*) of the host with the features.
func (m *identityModes) countMode(ctx context.Context, q querier, model *policy.Model, hc *policy.HostConfig, self,
	only, features string, strict bool) (int, string, error) {
	mode, _ := statemodel.IdentityModeOf(m.gate, m.certFrom, m.nowMs,
		slices.Contains(strings.Split(features, "\n"), devfeature.ServiceIdentityCert), strict)
	if mode != statemodel.IdentityModeCertificate {
		return len(m.keys.ServiceCallers(model, hc, self, only)), mode, nil
	}
	if m.data == nil {
		var err error
		if m.data, err = statemodel.LoadIdentityData(ctx, q, m.networkID, m.zone, MaxIdentityCallers); err != nil {
			return 0, "", err
		}
	}
	rows, _ := m.data.IdentityRows(model, hc, self, only)
	return len(rows), mode, nil
}

// identityCallers returns the number of the callers of each service identity and workload class with the option in
// the compiled state s, as the server nodes count them (internal/server: serviceConfigs, workloadIdentities): a
// service identity that is a host of the model, only the devices of its user for the audience own without the
// option; of a workload class, the most callers of one instance.
func identityCallers(ctx context.Context, q querier, networkID string, s *compiled, modes *identityModes) (
	[]identityCount, error) {
	hosts := map[string]policy.Host{}
	for _, h := range s.model.Hosts {
		if h.Service != "" {
			hosts[h.ID] = h
		}
	}
	var out []identityCount
	rows, err := q.QueryContext(ctx, `SELECT i.id, i.name, `+statemodel.ServiceIdentityOnSQL+`,
			`+strictSQL()+`, coalesce((SELECT p.features FROM device_postures p
				WHERE p.device_id = i.device_id), '')
		FROM service_identities i JOIN services s ON s.id = i.service_id WHERE i.network_id = ? AND i.removed_ms IS NULL
		AND `+statemodel.ServiceIdentityPermittedSQL+`
		ORDER BY i.id`, networkID)
	if err != nil {
		return nil, err
	}
	type service struct {
		id, name, features string
		on, strict         bool
	}
	var services []service
	for rows.Next() {
		var r service
		if err := rows.Scan(&r.id, &r.name, &r.on, &r.strict, &r.features); err != nil {
			rows.Close()
			return nil, err
		}
		services = append(services, r)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, r := range services {
		h, ok := hosts[r.id]
		if !ok || (!r.on && h.OwnUser == "") {
			continue
		}
		only := ""
		if !r.on {
			only = h.OwnUser
		}
		n, err := modes.count(ctx, q, s.model, s.out.Hosts[r.id], r.id, only, r.features, r.strict)
		if err != nil {
			return nil, err
		}
		out = append(out, identityCount{r.id, "the service identity " + r.name, n, r.strict})
	}
	// Plan 77 §4.3: each instance in its mode (the capability of the instance, identity: strict of the class).
	rows, err = q.QueryContext(ctx, `SELECT w.id, w.name, i.device_id, `+workloadStrictColumn("w.identity_strict")+`,
			coalesce((SELECT p.features FROM device_postures p WHERE p.device_id = i.device_id), '')
		FROM workload_classes w JOIN workload_instances i ON i.class_id = w.id
		WHERE w.network_id = ? AND w.identity = 1 ORDER BY w.id, i.device_id`, networkID)
	if err != nil {
		return nil, err
	}
	type instance struct {
		id, name, dev, features string
		strict                  bool
	}
	var instances []instance
	for rows.Next() {
		var r instance
		if err := rows.Scan(&r.id, &r.name, &r.dev, &r.strict, &r.features); err != nil {
			rows.Close()
			return nil, err
		}
		instances = append(instances, r)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, r := range instances {
		hc := s.out.Hosts[r.dev]
		if hc == nil {
			continue
		}
		n, err := modes.count(ctx, q, s.model, hc, r.dev, "", r.features, r.strict)
		if err != nil {
			return nil, err
		}
		if l := len(out); l > 0 && out[l-1].id == r.id {
			out[l-1].n = max(out[l-1].n, n)
			continue
		}
		out = append(out, identityCount{r.id, "the workload class " + r.name, n, r.strict})
	}
	return out, nil
}

// identityLimitReview adds the warning of the limit for each service identity and workload class that the change set
// brings to 80 % of the limit or over it: more callers after the change than before (prior: the identities with the
// option before the change). It refuses a change set that brings a strict service over the limit (plan 77 §4.6): a
// service that becomes strict, or a strict service with more callers than before.
func (c *changeSet) identityLimitReview(ctx context.Context, before, after *compiled, prior identityBefore) error {
	if any, err := c.exists(ctx, `SELECT 1 FROM service_identities i JOIN services s ON s.id = i.service_id
		WHERE i.network_id = ?1 AND i.removed_ms IS NULL AND `+statemodel.ServiceIdentityPermittedSQL+`
		UNION SELECT 1 FROM workload_classes WHERE network_id = ?1 AND identity = 1`, c.net.id); err != nil || !any {
		return err
	}
	keys, err := statemodel.LoadCallerKeys(ctx, c.tx) // S-530: one query for all tables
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
	now, err := identityCallers(ctx, c.tx, c.net.id, after, modes)
	if err != nil {
		return err
	}
	var was map[string]int
	for _, x := range now {
		if !nearIdentityLimit(x.n) {
			continue
		}
		if was == nil {
			// The state before the change has the same rows; the model before it decides the callers.
			list, err := identityCallers(ctx, c.tx, c.net.id, before, modes)
			if err != nil {
				return err
			}
			was = map[string]int{}
			for _, b := range list {
				if prior.permitted[b.id] {
					was[b.id] = b.n
				}
			}
		}
		if x.strict && x.n > MaxIdentityCallers && (!prior.strict[x.id] || x.n > was[x.id]) {
			return reject("the identity of the caller of %s: identity: strict with %d callers, more than the limit %d "+
				"(make the audience smaller, or turn identity: strict off)", x.what, x.n, MaxIdentityCallers)
		}
		if x.n > was[x.id] {
			c.extraWarnings = append(c.extraWarnings, identityLimitWarning(x.what, x.n))
		}
	}
	return nil
}
