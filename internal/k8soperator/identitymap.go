package k8soperator

// The ConfigMap magrathea-identity (plan 66 §5): one in each namespace with a Service whose publication has the
// identity of the caller (not off). The verifying sidecar of a backend mounts the key chain (the manifest chain of the
// network, signed.ChainFile) and reads the pin from network and its field service from service.<Service name>. The
// operator writes it only after a change (and at each resync), and removes it when no Service of the namespace has
// the identity any more. Each such Service owns it: the garbage collector removes it with the last one.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/k8sapi"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

// identityMap is the name of the ConfigMap.
const identityMap = "magrathea-identity"

// identityEntries collects the Services of each namespace with the identity of the caller.
type identityEntries map[string][]identityEntry

type identityEntry struct {
	svc     *Service
	service string // the field service: <service>.<namespace>.<cluster>, the device name of the proxy
}

// add adds the Service when its publication has the identity (active or waits).
func (e identityEntries) add(svc *Service, pub *apiv1.K8SPublication, cluster string) {
	if pub == nil || pub.GetIdentity() == "" || pub.GetIdentity() == "off" {
		return
	}
	p := pub.GetPublication()
	ns := svc.Metadata.Namespace
	e[ns] = append(e[ns], identityEntry{svc: svc, service: p.GetService() + "." + p.GetNamespace() + "." + cluster})
}

func identityMapPath(ns string) string {
	return "/api/v1/namespaces/" + ns + "/configmaps/" + identityMap
}

// writeIdentityMaps writes the ConfigMap of each namespace of entries, and removes the ones of the namespaces without
// an entry that this operator wrote.
func (o *Operator) writeIdentityMaps(ctx context.Context, st *apiv1.K8SServiceGetClusterResponse, entries identityEntries) []error {
	var errs []error
	var chain []byte
	if len(entries) > 0 {
		if len(st.GetManifests()) == 0 {
			// A node of an older release: no chain. The sidecar keeps the last one.
			o.log.Warn("the answer of GetCluster has no manifest chain: the ConfigMap " + identityMap + " waits")
			return nil
		}
		var err error
		if chain, err = signed.ChainFile(st.GetManifests()); err != nil {
			return []error{fmt.Errorf("the chain file: %w", err)}
		}
	}
	for ns, list := range entries {
		sort.Slice(list, func(i, j int) bool { return list[i].svc.Metadata.Name < list[j].svc.Metadata.Name })
		data := map[string]string{"network": strings.ToLower(o.cfg.Network.Fingerprint), "chain": string(chain)}
		var owners []k8sapi.OwnerReference
		for _, e := range list {
			data["service."+e.svc.Metadata.Name] = e.service
			owners = append(owners, k8sapi.OwnerReference{APIVersion: "v1", Kind: "Service", Name: e.svc.Metadata.Name,
				UID: e.svc.Metadata.UID})
		}
		body := map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": identityMap, "namespace": ns, "ownerReferences": owners,
				"labels": map[string]string{labelManagedBy: managedBy}},
			"data": data}
		if err := o.applyOnce(ctx, identityMapPath(ns), body); err != nil {
			errs = append(errs, fmt.Errorf("the ConfigMap %s/%s: %w", ns, identityMap, err))
		}
	}
	o.mu.Lock()
	var gone []string
	for ns := range o.identityNS {
		if _, ok := entries[ns]; !ok {
			gone = append(gone, ns)
		}
	}
	o.mu.Unlock()
	for _, ns := range gone {
		if err := o.api.Delete(ctx, identityMapPath(ns)); err != nil {
			errs = append(errs, fmt.Errorf("remove the ConfigMap %s/%s: %w", ns, identityMap, err))
			continue
		}
		o.mu.Lock()
		delete(o.identityNS, ns)
		delete(o.applied, identityMapPath(ns))
		o.mu.Unlock()
	}
	o.mu.Lock()
	for ns := range entries {
		o.identityNS[ns] = true
	}
	o.mu.Unlock()
	return errs
}

// applyOnce applies the object when it changed since the last apply (or the last resync).
func (o *Operator) applyOnce(ctx context.Context, path string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	h := string(sum[:])
	o.mu.Lock()
	same := o.applied[path] == h
	o.mu.Unlock()
	if same {
		return nil
	}
	if err := o.api.Apply(ctx, path, body, nil); err != nil {
		return err
	}
	o.mu.Lock()
	o.applied[path] = h
	o.mu.Unlock()
	return nil
}
