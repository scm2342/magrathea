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
// (plan 66 §4); service is the name of the class. More callers than fsm.MaxK8sIdentityCallers: no table (the
// library gives the kind unknown).
func workloadIdentities(ctx context.Context, q querier, networkID string, model *policy.Model, out *policy.Output) (
	map[string]*apiv1.K8SIdentityConfig, error) {
	rows, err := q.QueryContext(ctx, `SELECT i.device_id, w.name FROM workload_instances i
		JOIN workload_classes w ON w.id = i.class_id WHERE w.network_id = ? AND w.identity = 1`, networkID)
	if err != nil {
		return nil, err
	}
	classOf := map[string]string{}
	for rows.Next() {
		var dev, class string
		if err := rows.Scan(&dev, &class); err != nil {
			rows.Close()
			return nil, err
		}
		classOf[dev] = class
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(classOf) == 0 {
		return nil, nil
	}
	keys, err := statemodel.LoadCallerKeys(ctx, q)
	if err != nil {
		return nil, err
	}
	res := map[string]*apiv1.K8SIdentityConfig{}
	for dev, class := range classOf {
		hc := out.Hosts[dev]
		if hc == nil {
			continue
		}
		if callers := keys.ServiceCallers(model, hc, dev, ""); len(callers) <= fsm.MaxK8sIdentityCallers {
			res[dev] = &apiv1.K8SIdentityConfig{Service: class, Callers: callers}
		}
	}
	return res, nil
}
