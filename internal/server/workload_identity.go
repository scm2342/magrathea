package server

import (
	"context"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// workloadIdentities returns the caller table of each instance of a workload class with the option identity (plan 73
// §6), by the device of the instance: the callers that its inbound rules admit, as the table of a Kubernetes proxy
// (plan 66 §4); service is the name of the class. More callers than fsm.MaxIdentityCallers: no table (the
// library gives the kind unknown). It also returns the effective identity of each class with the option (by the
// class ID; plan 74 step f): active, or waits limit when an instance has no table because of the limit.
//
// Plan 77 §4.3, §4.7: an instance that reports device/service-identity-cert gets the mode certificate after the gate
// and the warm-up, unless the class is strict; the mode of the class is certificate only when each instance has it
// (a class without instances: the mode of an instance with the capability). stateMs is the time of the state.
func workloadIdentities(ctx context.Context, q querier, networkID, zone string, stateMs int64, model *policy.Model,
	out *policy.Output) (map[string]*apiv1.K8SIdentityConfig, map[string]identityState, error) {
	cert, err := loadIdentityCert(ctx, q, networkID)
	if err != nil {
		return nil, nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT w.id, w.name, coalesce(i.device_id, ''), w.identity_strict,
			coalesce((SELECT p.features FROM device_postures p WHERE p.device_id = i.device_id), '')
		FROM workload_classes w LEFT JOIN workload_instances i ON i.class_id = w.id
		WHERE w.network_id = ? AND w.identity = 1`, networkID)
	if err != nil {
		return nil, nil, err
	}
	type instance struct {
		classID, class, features string
		strict                   bool
	}
	instances := map[string]instance{}
	states := map[string]identityState{}
	for rows.Next() {
		var id, class, dev, features string
		var strict bool
		if err := rows.Scan(&id, &class, &dev, &strict, &features); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if _, ok := states[id]; !ok {
			st := identityState{state: identityActive, name: class, certFrom: cert.certFrom}
			st.mode, st.modeReason = cert.mode(stateMs, devfeature.ServiceIdentityCert, strict)
			states[id] = st
		}
		if dev != "" {
			instances[dev] = instance{id, class, features, strict}
		}
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	if len(instances) == 0 {
		return nil, states, nil
	}
	data, err := statemodel.LoadIdentityData(ctx, q, networkID, zone, fsm.MaxIdentityCallers)
	if err != nil {
		return nil, nil, err
	}
	res := map[string]*apiv1.K8SIdentityConfig{}
	epochDev := map[string]string{} // the class ID → the device of its epochGroups
	for dev, in := range instances {
		hc := out.Hosts[dev]
		if hc == nil {
			continue
		}
		st := states[in.classID]
		mode, reason := cert.mode(stateMs, in.features, in.strict)
		if st.mode == statemodel.IdentityModeCertificate && mode != statemodel.IdentityModeCertificate {
			st.mode, st.modeReason = mode, reason // an instance without the capability: the class says it
		}
		l := identityRows(data, mode, model, hc, dev, "")
		st.callers = max(st.callers, len(l.Rows))
		if len(l.Rows) <= fsm.MaxIdentityCallers {
			res[dev] = &apiv1.K8SIdentityConfig{Service: in.class, Callers: l.Rows, Mode: bundleMode(mode),
				CertPath: l.Path}
		} else {
			st.state, st.waits = identityWaits, waitsLimit
			// The groups of a new epoch: of the instance with the first device ID (the same on each node).
			if first, ok := epochDev[in.classID]; !ok || dev < first {
				epochDev[in.classID], st.epochGroups = dev, l.EpochGroups
			}
		}
		states[in.classID] = st
	}
	return res, states, nil
}
