package fsm

// The destinations for the repair of a gatekeeper (release 0.60, plan 79 §4.8, ADR-0105 item 9): a device or the
// device of a Kubernetes Service that a device with only gatekeeper causes can reach at some ports, for example the
// server of the device management system. The compiler gives the rules (statemodel.Repairs, policy.Repair). A
// destination is never in a scope (G-14): the view gatekeeper_scope leaves it out, and a change set that puts a
// destination into the members of a scope is refused.

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// The limits of the destinations (plan 79 §4.8).
const (
	maxGatekeeperDestinations = 8
	maxDestinationPorts       = 8
	destinationDevice         = "device"
	destinationK8sService     = "k8s-service"
)

// gatekeeperDestination is a checked destination: the ports are sorted and without duplicates.
type gatekeeperDestination struct {
	kind, target, proto string
	ports               []uint32
}

// portList is the value of the column ports: sorted, separated by commas.
func (d gatekeeperDestination) portList() string {
	s := make([]string, len(d.ports))
	for i, p := range d.ports {
		s[i] = strconv.Itoa(int(p))
	}
	return strings.Join(s, ",")
}

// gatekeeperDestinations checks the destinations of the settings: at most 8; each a device of the network (not revoked,
// not the device of a Kubernetes Service and not an instance of a workload class) or a Kubernetes Service of the
// network; tcp or udp; 1 to 8 ports of 1 to 65535; a target and a protocol only one time.
func (c *changeSet) gatekeeperDestinations(ctx context.Context, what string, list []*raftv1.GatekeeperDestination) ([]gatekeeperDestination, error) {
	if len(list) > maxGatekeeperDestinations {
		return nil, reject("%s: at most %d destinations for the repair", what, maxGatekeeperDestinations)
	}
	var out []gatekeeperDestination
	seen := map[string]bool{}
	for i, d := range list {
		where := fmt.Sprintf("%s: destination %d", what, i+1)
		g := gatekeeperDestination{kind: d.GetTargetKind(), target: d.GetTargetId(), proto: d.GetProto()}
		switch g.kind {
		case destinationDevice:
			if !ids.Valid(ids.Device, g.target) {
				return nil, reject("%s: device ID %q", where, g.target)
			}
			if err := c.mustExist(ctx, "device", g.target, qLiveDevice); err != nil {
				return nil, prefixed(where, err)
			}
			var agentless bool
			if err := c.tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM k8s_proxies WHERE device_id = ?1)
				OR EXISTS (SELECT 1 FROM workload_instances WHERE device_id = ?1)`, g.target).Scan(&agentless); err != nil {
				return nil, err
			}
			if agentless {
				return nil, reject("%s: the device %s is the device of a Kubernetes Service or an instance of a workload "+
					"class: name a Kubernetes Service with the kind %s", where, g.target, destinationK8sService)
			}
		case destinationK8sService:
			if !ids.Valid(ids.Publication, g.target) {
				return nil, reject("%s: Kubernetes Service ID %q", where, g.target)
			}
			if err := c.mustExist(ctx, "Kubernetes Service", g.target, `SELECT 1 FROM k8s_publications p
				JOIN k8s_clusters k ON k.id = p.cluster_id WHERE p.id = ? AND k.network_id = ?`); err != nil {
				return nil, prefixed(where, err)
			}
		default:
			return nil, reject("%s: the kind is %s or %s, not %q", where, destinationDevice, destinationK8sService, g.kind)
		}
		if g.proto != "tcp" && g.proto != "udp" {
			return nil, reject("%s: the protocol is tcp or udp, not %q", where, g.proto)
		}
		if n := len(d.GetPorts()); n == 0 || n > maxDestinationPorts {
			return nil, reject("%s: 1 to %d ports, not %d", where, maxDestinationPorts, n)
		}
		for _, p := range d.GetPorts() {
			if p == 0 || p > 65535 {
				return nil, reject("%s: the port %d is not in 1 to 65535", where, p)
			}
			if !slices.Contains(g.ports, p) {
				g.ports = append(g.ports, p)
			}
		}
		slices.Sort(g.ports)
		if k := g.target + " " + g.proto; seen[k] {
			return nil, reject("%s: %s %s is two times in the list (give all ports in one destination)", where, g.target,
				g.proto)
		} else {
			seen[k] = true
		}
		out = append(out, g)
	}
	return out, nil
}

// writeDestinations replaces the destinations of the gatekeeper.
func (c *changeSet) writeDestinations(ctx context.Context, id string, list []gatekeeperDestination) error {
	if err := c.exec(ctx, `DELETE FROM gatekeeper_destinations WHERE gatekeeper_id = ?`, id); err != nil {
		return err
	}
	for _, d := range list {
		if err := c.exec(ctx, `INSERT INTO gatekeeper_destinations (gatekeeper_id, target_kind, target_id, proto, ports)
			VALUES (?, ?, ?, ?, ?)`, id, d.kind, d.target, d.proto, d.portList()); err != nil {
			return err
		}
	}
	return nil
}

// destinationPorts returns the destinations of the gatekeeper as keys "<target> <proto> <port>" (for the class of a
// SetGatekeeper: a new key is more power).
func destinationPorts(ctx context.Context, q querier, id string) (map[string]bool, error) {
	rows, err := column(ctx, q, `SELECT target_id || ' ' || proto || ' ' || ports FROM gatekeeper_destinations
		WHERE gatekeeper_id = ?`, id)
	out := map[string]bool{}
	for _, r := range rows {
		f := strings.Fields(r)
		if len(f) != 3 {
			continue
		}
		for _, p := range strings.Split(f[2], ",") {
			out[f[0]+" "+f[1]+" "+p] = true
		}
	}
	return out, err
}

// moreDestinations reports whether the settings name a destination, a protocol or a port that the gatekeeper does not
// have (critical, plan 79 §4.7). An error of the read counts as more.
func moreDestinations(ctx context.Context, q querier, id string, list []*raftv1.GatekeeperDestination) bool {
	have, err := destinationPorts(ctx, q, id)
	if err != nil {
		return true
	}
	for _, d := range list {
		for _, p := range d.GetPorts() {
			if !have[d.GetTargetId()+" "+d.GetProto()+" "+strconv.Itoa(int(p))] {
				return true
			}
		}
	}
	return false
}

// destinationsInScopes returns the destination devices of the gatekeepers of the network that are members of the scope
// of a gatekeeper of the network (keys "<device> <gatekeeper of the scope>"; both not revoked). Before the gate: nil.
func destinationsInScopes(ctx context.Context, a *apply, networkID string) (map[string]bool, error) {
	if open, err := gateOpen(ctx, a, featureGatekeeper); err != nil || !open {
		return nil, err
	}
	rows, err := column(ctx, a.tx, `SELECT DISTINCT x.target_id || ' ' || m.gatekeeper_id FROM gatekeeper_destinations x
		JOIN gatekeepers g ON g.id = x.gatekeeper_id AND g.revoked_ms IS NULL AND g.network_id = ?
		JOIN gatekeeper_members m ON m.device_id = x.target_id
		WHERE x.target_kind = 'device'`, networkID)
	out := map[string]bool{}
	for _, r := range rows {
		out[r] = true
	}
	return out, err
}

// refuseDestinationsInScopes refuses a change set that puts a destination for the repair into the members of the scope
// of a gatekeeper (G-14: a destination is never in a scope; carries-traffic): a new destination in a scope, a new scope
// with a destination, or a new membership of a destination (a group, a profile, an owner). before is
// destinationsInScopes before the operations; a destination that was in a scope before stays (the view leaves it out).
func refuseDestinationsInScopes(ctx context.Context, a *apply, networkID string, before map[string]bool) error {
	after, err := destinationsInScopes(ctx, a, networkID)
	if err != nil {
		return err
	}
	var added []string
	for k := range after {
		if !before[k] {
			added = append(added, k)
		}
	}
	if len(added) == 0 {
		return nil
	}
	slices.Sort(added)
	dev, gk, _ := strings.Cut(added[0], " ")
	var devName, gkName string
	_ = a.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, dev).Scan(&devName)
	_ = a.tx.QueryRowContext(ctx, `SELECT name FROM gatekeepers WHERE id = ?`, gk).Scan(&gkName)
	return reject("the device %s (%s) is a destination for the repair and would be in the scope of the gatekeeper %s: "+
		"a destination is never in a scope (carries-traffic)", devName, dev, gkName)
}
