package server

import (
	"context"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// workloadIdentities returns the caller table of each instance of a workload class with the option identity (plan 73
// §6), by the device of the instance: the callers that its inbound rules admit, as the table of a Kubernetes proxy
// (plan 66 §4); service is the name of the class. More callers than fsm.MaxIdentityCallers: no table (the
// library gives the kind unknown). It also returns the effective identity of each class with the option (by the
// class ID; plan 74 step f): active, or waits limit when an instance has no table because of the limit.
func workloadIdentities(ctx context.Context, q querier, networkID string, model *policy.Model, out *policy.Output) (
	map[string]*apiv1.K8SIdentityConfig, map[string]identityState, error) {
	rows, err := q.QueryContext(ctx, `SELECT w.id, w.name, coalesce(i.device_id, '') FROM workload_classes w
		LEFT JOIN workload_instances i ON i.class_id = w.id WHERE w.network_id = ? AND w.identity = 1`, networkID)
	if err != nil {
		return nil, nil, err
	}
	type instance struct{ classID, class string }
	instances := map[string]instance{}
	states := map[string]identityState{}
	for rows.Next() {
		var id, class, dev string
		if err := rows.Scan(&id, &class, &dev); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if _, ok := states[id]; !ok {
			states[id] = identityState{state: identityActive, name: class}
		}
		if dev != "" {
			instances[dev] = instance{id, class}
		}
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	if len(instances) == 0 {
		return nil, states, nil
	}
	keys, err := statemodel.LoadCallerKeys(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	res := map[string]*apiv1.K8SIdentityConfig{}
	for dev, in := range instances {
		hc := out.Hosts[dev]
		if hc == nil {
			continue
		}
		callers := keys.ServiceCallers(model, hc, dev, "")
		st := states[in.classID]
		st.callers = max(st.callers, len(callers))
		if len(callers) <= fsm.MaxIdentityCallers {
			res[dev] = &apiv1.K8SIdentityConfig{Service: in.class, Callers: callers}
		} else {
			st.state, st.waits = identityWaits, waitsLimit
		}
		states[in.classID] = st
	}
	return res, states, nil
}
