package statemodel

import (
	"context"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/policy"
)

// ServiceCallers returns the table of the callers of a service identity (plan 64 §6) or of the proxy of a Kubernetes
// publication (plan 66 §4): each device and server node of the model that an inbound rule of the identity admits (a
// rule with a group or a host, also a rule to any; not a rule with a CIDR), with
// its addresses, its names, the login of its user, the groups of the audience (the groups that a rule of the
// identity names, without u: and mg:) that it has, and its Nebula key. only: the login of the user whose devices are
// the only callers (the audience own without the option). A source without a recorded Nebula key is left out: it is
// unknown to the backend.
func ServiceCallers(ctx context.Context, q Querier, model *policy.Model, hc *policy.HostConfig, self, only string) (
	[]*apiv1.ServiceCaller, error) {
	if hc == nil {
		return nil, nil
	}
	keys, err := LoadCallerKeys(ctx, q)
	if err != nil {
		return nil, err
	}
	return keys.ServiceCallers(model, hc, self, only), nil
}

// CallerKeys are the Nebula public keys of the devices and the server nodes, by ID: one query for all tables of a
// review or a configuration build (S-530, SR-2026-12-25), not one for each caller of each service.
type CallerKeys map[string][]byte

// LoadCallerKeys reads the Nebula public keys of the devices and the server nodes.
func LoadCallerKeys(ctx context.Context, q Querier) (CallerKeys, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, nebula_pubkey FROM devices WHERE length(nebula_pubkey) > 0
		UNION ALL SELECT id, nebula_pubkey FROM nodes WHERE length(nebula_pubkey) > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := CallerKeys{}
	for rows.Next() {
		var id string
		var key []byte
		if err := rows.Scan(&id, &key); err != nil {
			return nil, err
		}
		keys[id] = key
	}
	return keys, rows.Err()
}

// ServiceCallers is ServiceCallers of the package with the keys that the caller read before.
func (keys CallerKeys) ServiceCallers(model *policy.Model, hc *policy.HostConfig, self, only string) []*apiv1.ServiceCaller {
	if hc == nil {
		return nil
	}
	audience := audienceOf(hc)
	var res []*apiv1.ServiceCaller
	for _, p := range model.Hosts {
		if c := keys.callerRow(p, hc, audience, self, only); c != nil {
			res = append(res, c)
		}
	}
	slices.SortFunc(res, func(a, b *apiv1.ServiceCaller) int { return strings.Compare(a.GetIp4(), b.GetIp4()) })
	return res
}

// callerRow returns the row of the host p in the table of the callers of the service of hc (nil: no row).
func (keys CallerKeys) callerRow(p policy.Host, hc *policy.HostConfig, audience map[string]bool, self,
	only string) *apiv1.ServiceCaller {
	// A service identity, a bridge identity and a proxy of a Kubernetes publication (mg:service) are not callers:
	// the backend gets unknown for them (plan 66 §4).
	if p.ID == self || !p.Operational || p.Service != "" || p.Bridge != "" || (p.Device == "" && p.Node == "") ||
		slices.Contains(p.Groups, policy.GroupService) || !hc.Admits(p) {
		return nil
	}
	c := &apiv1.ServiceCaller{Ip4: p.IP4.String(), Ip6: p.IP6.String(), CertName: p.CertName}
	for _, g := range p.Groups {
		if l, ok := strings.CutPrefix(g, "u:"); ok && p.Device != "" {
			c.Login = l
		} else if audience[g] {
			c.Groups = append(c.Groups, g)
		}
	}
	if only != "" && c.Login != only {
		return nil
	}
	if p.Device != "" {
		c.Kind, c.Name = "device", p.Device
	} else {
		c.Kind, c.Name = "node", p.Node
	}
	if c.NebulaPubkey = keys[p.ID]; len(c.NebulaPubkey) == 0 {
		return nil
	}
	slices.Sort(c.Groups)
	return c
}
