package statemodel

import (
	"context"
	"database/sql"
	"errors"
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
	audience := map[string]bool{}
	for _, r := range hc.Firewall.Inbound {
		if r.CIDR == "" && r.LocalCIDR == "" && r.Group != "" && !strings.HasPrefix(r.Group, "u:") &&
			!strings.HasPrefix(r.Group, "mg:") {
			audience[r.Group] = true
		}
	}
	var res []*apiv1.ServiceCaller
	for _, p := range model.Hosts {
		// A service identity, a bridge identity and a proxy of a Kubernetes publication (mg:service) are not callers:
		// the backend gets unknown for them (plan 66 §4).
		if p.ID == self || !p.Operational || p.Service != "" || p.Bridge != "" || (p.Device == "" && p.Node == "") ||
			slices.Contains(p.Groups, policy.GroupService) || !hc.Admits(p) {
			continue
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
			continue
		}
		var err error
		if p.Device != "" {
			c.Kind, c.Name = "device", p.Device
			err = q.QueryRowContext(ctx, `SELECT nebula_pubkey FROM devices WHERE id = ?`, p.ID).Scan(&c.NebulaPubkey)
		} else {
			c.Kind, c.Name = "node", p.Node
			err = q.QueryRowContext(ctx, `SELECT nebula_pubkey FROM nodes WHERE id = ?`, p.ID).Scan(&c.NebulaPubkey)
		}
		if errors.Is(err, sql.ErrNoRows) || len(c.NebulaPubkey) == 0 {
			continue
		} else if err != nil {
			return nil, err
		}
		slices.Sort(c.Groups)
		res = append(res, c)
	}
	slices.SortFunc(res, func(a, b *apiv1.ServiceCaller) int { return strings.Compare(a.GetIp4(), b.GetIp4()) })
	return res, nil
}
