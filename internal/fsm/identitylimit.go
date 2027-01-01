package fsm

import (
	"context"
	"fmt"

	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// The warning of the review for the limit of the identity of the caller (ADR-0104 item 9): a change set that brings a
// service identity, a Kubernetes publication or a workload class to 80 % of MaxIdentityCallers or more gets a warning.
// Over the limit, the server nodes send no table, and the backends get the kind unknown for each caller. For a
// Kubernetes publication the review refuses a change over the limit (k8sIdentityReview); the other kinds only get the
// warning, because new devices alone can also bring an identity over the limit.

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

// identityCount is the number of the callers of one service identity or workload class in a compiled state.
type identityCount struct {
	id, what string
	n        int
}

// identitiesPermitted returns the IDs of the service identities and of the workload classes whose option permits
// the identity of the caller (before the operations of a change set: an identity that was off had no callers).
func identitiesPermitted(ctx context.Context, q querier, networkID string) (map[string]bool, error) {
	list, err := column(ctx, q, `SELECT i.id FROM service_identities i JOIN services s ON s.id = i.service_id
		WHERE i.network_id = ?1 AND i.removed_ms IS NULL AND `+statemodel.ServiceIdentityPermittedSQL+`
		UNION SELECT id FROM workload_classes WHERE network_id = ?1 AND identity = 1`, networkID)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, id := range list {
		out[id] = true
	}
	return out, nil
}

// identityCallers returns the number of the callers of each service identity and workload class with the option in
// the compiled state s, as the server nodes count them (internal/server: serviceConfigs, workloadIdentities): a
// service identity that is a host of the model, only the devices of its user for the audience own without the
// option; of a workload class, the most callers of one instance.
func identityCallers(ctx context.Context, q querier, networkID string, s *compiled, keys statemodel.CallerKeys) (
	[]identityCount, error) {
	hosts := map[string]policy.Host{}
	for _, h := range s.model.Hosts {
		if h.Service != "" {
			hosts[h.ID] = h
		}
	}
	var out []identityCount
	rows, err := q.QueryContext(ctx, `SELECT i.id, i.name, `+statemodel.ServiceIdentityOnSQL+` FROM service_identities i
		JOIN services s ON s.id = i.service_id WHERE i.network_id = ? AND i.removed_ms IS NULL
		AND `+statemodel.ServiceIdentityPermittedSQL+`
		ORDER BY i.id`, networkID)
	if err != nil {
		return nil, err
	}
	type service struct {
		id, name string
		on       bool
	}
	var services []service
	for rows.Next() {
		var r service
		if err := rows.Scan(&r.id, &r.name, &r.on); err != nil {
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
		out = append(out, identityCount{r.id, "the service identity " + r.name,
			len(keys.ServiceCallers(s.model, s.out.Hosts[r.id], r.id, only))})
	}
	rows, err = q.QueryContext(ctx, `SELECT w.id, w.name, i.device_id FROM workload_classes w
		JOIN workload_instances i ON i.class_id = w.id WHERE w.network_id = ? AND w.identity = 1 ORDER BY w.id`,
		networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, dev string
		if err := rows.Scan(&id, &name, &dev); err != nil {
			return nil, err
		}
		hc := s.out.Hosts[dev]
		if hc == nil {
			continue
		}
		n := len(keys.ServiceCallers(s.model, hc, dev, ""))
		if l := len(out); l > 0 && out[l-1].id == id {
			out[l-1].n = max(out[l-1].n, n)
			continue
		}
		out = append(out, identityCount{id, "the workload class " + name, n})
	}
	return out, rows.Err()
}

// identityLimitReview adds the warning of the limit for each service identity and workload class that the change set
// brings to 80 % of the limit or over it: more callers after the change than before (permitted: the identities with
// the option before the change).
func (c *changeSet) identityLimitReview(ctx context.Context, before, after *compiled, permitted map[string]bool) error {
	if any, err := c.exists(ctx, `SELECT 1 FROM service_identities i JOIN services s ON s.id = i.service_id
		WHERE i.network_id = ?1 AND i.removed_ms IS NULL AND `+statemodel.ServiceIdentityPermittedSQL+`
		UNION SELECT 1 FROM workload_classes WHERE network_id = ?1 AND identity = 1`, c.net.id); err != nil || !any {
		return err
	}
	keys, err := statemodel.LoadCallerKeys(ctx, c.tx) // S-530: one query for all tables
	if err != nil {
		return err
	}
	now, err := identityCallers(ctx, c.tx, c.net.id, after, keys)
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
			list, err := identityCallers(ctx, c.tx, c.net.id, before, keys)
			if err != nil {
				return err
			}
			was = map[string]int{}
			for _, b := range list {
				if permitted[b.id] {
					was[b.id] = b.n
				}
			}
		}
		if x.n > was[x.id] {
			c.extraWarnings = append(c.extraWarnings, identityLimitWarning(x.what, x.n))
		}
	}
	return nil
}
