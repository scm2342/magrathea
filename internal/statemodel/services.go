package statemodel

import (
	"context"
	"slices"

	"github.com/scm2342/magrathea/internal/policy"
)

// Services adds the identities of the services of devices to the model (plan 61 §3, ADR-0093). An identity is a host
// with the device name <service>.<host>, the groups of its service and mg:device-service; nothing of its host (R-01,
// R-02). It follows its host (R-07): it is in the model only while the gate is on, its service is active and its host
// is an operational host of the model without a restriction (auto-restricted, restricted by a document). A host that
// is revoked, suspended, lapsed or pending is not operational. The services of the admins are on devices of profiles;
// the requests of devices (plan 61 step c) are not in the state yet.
func Services(ctx context.Context, q Querier, networkID, zone string, model *policy.Model) error {
	var mode, cidr4, cidr6 string
	if err := q.QueryRowContext(ctx, `SELECT device_services, cidr4, cidr6 FROM networks WHERE id = ?`, networkID).
		Scan(&mode, &cidr4, &cidr6); err != nil {
		return err
	}
	if mode == "off" {
		return nil
	}
	hosts := map[string]policy.Host{} // a copy: the loop appends to model.Hosts
	for _, h := range model.Hosts {
		hosts[h.ID] = h
	}
	rows, err := q.QueryContext(ctx, `SELECT i.id, i.name, i.service_id, i.device_id, i.host_number
		FROM service_identities i JOIN services s ON s.id = i.service_id
		WHERE i.network_id = ? AND i.removed_ms IS NULL AND s.state = 'active' AND s.source = 'admin'
		ORDER BY i.id`, networkID)
	if err != nil {
		return err
	}
	type identity struct {
		id, name, service, device string
		host                      uint32
	}
	var idents []identity
	for rows.Next() {
		var x identity
		if err := rows.Scan(&x.id, &x.name, &x.service, &x.device, &x.host); err != nil {
			rows.Close()
			return err
		}
		idents = append(idents, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	groups := map[string][]string{}
	for _, x := range idents {
		h, ok := hosts[x.device]
		if !ok || !h.Operational || h.Server || slices.Equal(h.Groups, []string{policy.GroupNewDevice}) ||
			slices.Equal(h.Groups, []string{policy.GroupRestricted}) {
			continue
		}
		g, ok := groups[x.service]
		if !ok {
			if g, err = list(ctx, q, `SELECT g.name FROM service_groups sg JOIN groups g ON g.id = sg.group_id
				WHERE sg.service_id = ? AND g.deleted_ms IS NULL`, x.service); err != nil {
				return err
			}
			g = append(g, policy.GroupDeviceService)
			slices.Sort(g)
			groups[x.service] = g
		}
		ip4, ip6, err := LeaseAddrs(cidr4, cidr6, x.host)
		if err != nil {
			return err
		}
		model.Hosts = append(model.Hosts, policy.Host{ID: x.id, Device: x.name, CertName: x.name + "." + zone,
			Groups: slices.Clone(g), Operational: true, IP4: ip4, IP6: ip6, Service: x.service})
	}
	return nil
}
