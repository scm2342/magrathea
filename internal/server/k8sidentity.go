package server

import (
	"context"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// The effective identity of the caller (plan 66 §4; plan 74 step f: the same words for each kind, a Kubernetes
// publication, a service of a device and a workload class): off (the option does not permit it), active (the host
// gets the table), or waits with a reason.
const (
	identityOff    = "off"
	identityActive = "active"
	identityWaits  = "waits"
)

// The reasons of waits (identity_waits).
const (
	waitsGate       = "gate"       // not all server nodes have the feature (k8s/identity, services/identity)
	waitsCapability = "capability" // the host does not report the capability of the identity
	waitsLimit      = "limit"      // more callers than fsm.MaxIdentityCallers: no table (no cut)
	// waitsAnnotation: the Service does not have magrathea.io/proxy-protocol: v2 (the status report of the proxy
	// says it): the proxy sends no header, and the cluster does not get the table.
	waitsAnnotation = "annotation"
)

// identityState is the effective identity of the caller of a service of a device or of a workload class. name is the
// name in the metrics (the device name of the service identity, the name of the class); callers is the number of the
// callers when the server nodes counted them (active or waits limit; of a class, the most of one instance), else -1.
type identityState struct {
	state, waits, name string
	callers            int
	// Plan 77 §4.3: the mode (statemodel.IdentityMode*; empty: not decided, for example a kind of step d), the
	// reason of the mode table, and the end of the warm-up (0: the gate is not enabled).
	mode, modeReason string
	certFrom         int64
}

// identityOf returns the effective identity from a map of the snapshot (off when the map does not name the ID).
func identityOf(m map[string]identityState, id string) (state, waits string) {
	if st, ok := m[id]; ok {
		return st.state, st.waits
	}
	return identityOff, ""
}

// k8sIdentity is the effective identity of the caller of one publication, with its table when it is active.
type k8sIdentity struct {
	state, waits string
	device       string                   // the device of the proxy
	config       *apiv1.K8SIdentityConfig // only when active
	name         string                   // <cluster>/<namespace>/<Service>, the name in the metrics
	callers      int                      // the number of the callers (active or waits limit), else -1
}

// k8sIdentities returns the effective identity of the caller of each publication that its namespace entry permits,
// by publication ID; the other publications are off. The table of the callers is the one of a service of a device
// (statemodel.ServiceCallers): the sources that an inbound rule of the proxy admits, also a rule to any. The proxy
// gets it only with the gate, the capability, and at most fsm.MaxIdentityCallers rows.
func k8sIdentities(ctx context.Context, q querier, networkID string, model *policy.Model, out *policy.Output) (
	map[string]k8sIdentity, error) {
	pubs, err := fsm.K8sIdentityPublications(ctx, q, networkID)
	if err != nil || len(pubs) == 0 {
		return nil, err
	}
	var gate int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM enabled_features WHERE feature = ?`,
		fsm.FeatureK8sIdentity).Scan(&gate); err != nil {
		return nil, err
	}
	res := map[string]k8sIdentity{}
	var keys statemodel.CallerKeys // read at the first use: one query for all tables (S-530)
	for _, p := range pubs {
		st := k8sIdentity{state: identityWaits, device: p.Device, name: p.Cluster + "/" + p.Namespace + "/" + p.Service,
			callers: -1}
		var features string
		var blob []byte
		if p.Device != "" {
			if err := q.QueryRowContext(ctx, `SELECT coalesce((SELECT features FROM device_postures
				WHERE device_id = ?), ''), (SELECT posture FROM device_postures WHERE device_id = ?)`, p.Device,
				p.Device).Scan(&features, &blob); err != nil {
				return nil, err
			}
		}
		posture := &apiv1.Posture{}
		_ = proto.Unmarshal(blob, posture) // a report of the proxy: informational (ADR-0014); bad: no annotation
		switch {
		case gate == 0:
			st.waits = waitsGate
		case p.Device == "" || !slices.Contains(strings.Split(features, "\n"), devfeature.ServiceIdentitySigned):
			st.waits = waitsCapability
		case posture.GetK8SProxyProtocol() != "v2":
			st.waits = waitsAnnotation
		default:
			if keys == nil {
				if keys, err = statemodel.LoadCallerKeys(ctx, q); err != nil {
					return nil, err
				}
			}
			callers := keys.ServiceCallers(model, out.Hosts[p.Device], p.Device, "")
			st.callers = len(callers)
			if len(callers) > fsm.MaxIdentityCallers {
				st.waits = waitsLimit
				break
			}
			st.state, st.config = identityActive, &apiv1.K8SIdentityConfig{Service: p.ProxyName, Callers: callers}
		}
		res[p.ID] = st
	}
	return res, nil
}

// k8sIdentityOf returns the effective identity of a publication from the snapshot of the configuration (off when the
// snapshot does not name it).
func (snap *snapshot) k8sIdentityOf(pub string) (state, waits string) {
	if st, ok := snap.k8sIdentity[pub]; ok {
		return st.state, st.waits
	}
	return identityOff, ""
}

// The kinds of an identity of the caller in the metrics and the webhook event (ADR-0104 item 9).
const (
	identityKindService  = "service"
	identityKindK8s      = "k8s"
	identityKindWorkload = "workload"
)

// snapIdentity is the effective identity of the caller of one service identity, publication or workload class.
type snapIdentity struct {
	kind, id string
	identityState
}

// identities returns the effective identity of the caller of each service identity, Kubernetes publication and
// workload class whose option permits the identity, sorted by the kind and the ID.
func (snap *snapshot) identities() []snapIdentity {
	var out []snapIdentity
	add := func(kind string, states map[string]identityState) {
		n := len(out)
		for id, st := range states {
			out = append(out, snapIdentity{kind, id, st})
		}
		slices.SortFunc(out[n:], func(a, b snapIdentity) int { return strings.Compare(a.id, b.id) })
	}
	k8s := map[string]identityState{}
	for id, st := range snap.k8sIdentity {
		k8s[id] = identityState{state: st.state, waits: st.waits, name: st.name, callers: st.callers}
	}
	add(identityKindK8s, k8s)
	add(identityKindService, snap.serviceIdentity)
	add(identityKindWorkload, snap.workloadIdentity)
	return out
}

// k8sIdentityFields returns the field identity of each namespace entry of the network ("<cluster>/<namespace>": the
// list, separated by commas), for the audit event of a change (plan 66 §4).
func (s *Server) k8sIdentityFields(ctx context.Context) (map[string]string, error) {
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT c.name || '/' || n.namespace, n.identity FROM k8s_namespaces n
		JOIN k8s_clusters c ON c.id = n.cluster_id WHERE n.identity <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var entry, list string
		if err := rows.Scan(&entry, &list); err != nil {
			return nil, err
		}
		out[entry] = list
	}
	return out, rows.Err()
}

// auditK8sIdentity writes the event k8s.identity for each namespace entry whose field identity a change set changed
// (plan 66 §4): the permission of a cluster to learn the logins and devices of the callers. before is the result of
// k8sIdentityFields before the change set; nil (an error before) writes nothing.
func (s *Server) auditK8sIdentity(ctx context.Context, actor, changeSet string, before map[string]string) {
	if before == nil {
		return
	}
	after, err := s.k8sIdentityFields(ctx)
	if err != nil {
		s.log.Error("the audit of the identity of Kubernetes publications", "change_set", changeSet, "error", err)
		return
	}
	var entries []string
	for e := range before {
		entries = append(entries, e)
	}
	for e := range after {
		if _, ok := before[e]; !ok {
			entries = append(entries, e)
		}
	}
	slices.Sort(entries)
	for _, e := range entries {
		if before[e] == after[e] {
			continue
		}
		cluster, ns, _ := strings.Cut(e, "/")
		s.audit(ctx, actor, auditK8sIdentity, changeSet, map[string]any{"cluster": cluster, "namespace": ns,
			"before": before[e], "after": after[e]})
	}
}
