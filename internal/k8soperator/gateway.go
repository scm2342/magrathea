package k8soperator

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/k8sapi"
)

// The Gateway API (plan 59 §3.2, §3.4): the link of a Service to its Gateway, and the names of the routes of the
// Gateway.

const (
	gatewayGroup = "gateway.networking.k8s.io"
	gatewayAPI   = "/apis/" + gatewayGroup + "/v1"
	// annGateway names a Gateway of the namespace of the Service, for a controller without the labels (plan 59 §3.4).
	annGateway = "magrathea.io/gateway"
	// The labels of Envoy Gateway on the Service of a Gateway (the defaults of the chart).
	defGatewayNameLabel      = "gateway.envoyproxy.io/owning-gateway-name"
	defGatewayNamespaceLabel = "gateway.envoyproxy.io/owning-gateway-namespace"
	// The kinds of a namespace entry (plan 59 §3.2).
	kindServices   = "services"
	kindController = "controller"
	// eventInterval is the time after which the operator writes the same Event to a route again.
	eventInterval = time.Hour
)

// routeKinds are the kinds of the routes that give names, with their collections and the protocols of the listeners
// that they attach to.
var routeKinds = []struct {
	kind, resource string
	protocols      []string
}{
	{"HTTPRoute", "httproutes", []string{"HTTP", "HTTPS"}},
	{"GRPCRoute", "grpcroutes", []string{"HTTP", "HTTPS"}},
	{"TLSRoute", "tlsroutes", []string{"TLS"}},
}

// Gateway is a Gateway of the Gateway API (the fields that the operator reads).
type Gateway struct {
	Metadata k8sapi.ObjectMeta `json:"metadata"`
	Spec     struct {
		GatewayClassName string     `json:"gatewayClassName"`
		Listeners        []Listener `json:"listeners"`
	} `json:"spec"`
}

// Listener is a listener of a Gateway.
type Listener struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname,omitempty"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

// ParentRef is a parent of a route.
type ParentRef struct {
	Group       *string `json:"group,omitempty"` // default gateway.networking.k8s.io
	Kind        string  `json:"kind,omitempty"`  // default Gateway
	Namespace   string  `json:"namespace,omitempty"`
	Name        string  `json:"name"`
	SectionName string  `json:"sectionName,omitempty"`
	Port        int     `json:"port,omitempty"`
}

// gateway reports whether the reference names the Gateway ns/name; ns is the namespace of the route.
func (p ParentRef) gateway(routeNS, ns, name string) bool {
	g := gatewayGroup
	if p.Group != nil {
		g = *p.Group
	}
	return g == gatewayGroup && cmp.Or(p.Kind, "Gateway") == "Gateway" && cmp.Or(p.Namespace, routeNS) == ns &&
		p.Name == name
}

// same reports whether two references of the same route name the same parent and listener.
func (p ParentRef) same(routeNS string, q ParentRef) bool {
	return p.gateway(routeNS, cmp.Or(q.Namespace, routeNS), q.Name) && q.gateway(routeNS, cmp.Or(p.Namespace, routeNS),
		p.Name) && p.SectionName == q.SectionName && p.Port == q.Port
}

// Route is an HTTPRoute, a GRPCRoute or a TLSRoute.
type Route struct {
	Kind     string `json:"-"` // from the collection
	Metadata struct {
		k8sapi.ObjectMeta
		Created time.Time `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec struct {
		ParentRefs []ParentRef `json:"parentRefs"`
		Hostnames  []string    `json:"hostnames"`
	} `json:"spec"`
	Status struct {
		Parents []struct {
			ParentRef      ParentRef   `json:"parentRef"`
			ControllerName string      `json:"controllerName"`
			Conditions     []Condition `json:"conditions"`
		} `json:"parents"`
	} `json:"status"`
}

// object is the source object of a name of the route: <kind>/<name>.
func (r *Route) object() string { return r.Kind + "/" + r.Metadata.Name }

// accepted reports whether the controller accepted the route for the parent p in its current generation.
func (r *Route) accepted(p ParentRef, controller string) bool {
	for _, s := range r.Status.Parents {
		if s.ControllerName != controller || !s.ParentRef.same(r.Metadata.Namespace, p) {
			continue
		}
		for _, c := range s.Conditions {
			if c.Type == "Accepted" && c.Status == "True" && c.ObservedGeneration == r.Metadata.Generation {
				return true
			}
		}
	}
	return false
}

// gatewayLink is the Gateway of a Service.
type gatewayLink struct {
	namespace, name string
}

// nsKind returns the kind of the entry of the namespace in the cluster object (the entry "*" for the other
// namespaces), or "" without an entry.
func nsKind(c *raftv1.PutK8SCluster, ns string) string {
	var star *raftv1.K8SNamespace
	for _, e := range c.GetNamespaces() {
		switch e.GetNamespace() {
		case ns:
			return cmp.Or(e.GetKind(), kindServices)
		case "*":
			star = e
		}
	}
	if star != nil {
		return cmp.Or(star.GetKind(), kindServices)
	}
	return ""
}

// gatewayOf returns the Gateway of a Service (plan 59 §3.2, §3.4). The labels of the gateway controller count in a
// controller namespace, and in the namespace of the Gateway (the Gateway Namespace Mode); the annotation
// magrathea.io/gateway names a Gateway of the namespace of the Service. required: the Service is in a controller
// namespace (without a link it is not published).
func (o *Operator) gatewayOf(c *raftv1.PutK8SCluster, svc *Service) (link *gatewayLink, required bool) {
	ns := svc.Metadata.Namespace
	name := svc.Metadata.Labels[o.cfg.Gateway.NameLabel]
	gns := svc.Metadata.Labels[o.cfg.Gateway.NamespaceLabel]
	if nsKind(c, ns) == kindController {
		if !validLabel(name, 253) || !validLabel(gns, 63) || gns == ns {
			return nil, true
		}
		return &gatewayLink{namespace: gns, name: name}, true
	}
	if gns == ns && validLabel(name, 253) {
		return &gatewayLink{namespace: ns, name: name}, false
	}
	if a := strings.TrimSpace(svc.Metadata.Annotations[annGateway]); validLabel(a, 253) {
		return &gatewayLink{namespace: ns, name: a}, false
	}
	return nil, false
}

// validLabel reports whether s is a name of an object of Kubernetes (lower case, digits, '-' and '.').
func validLabel(s string, maxLen int) bool {
	return s != "" && len(s) <= maxLen && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.')
	})
}

// gatewayState is the Gateway API of one reconcile: the routes of all kinds, read one time.
type gatewayState struct {
	routes  []*Route
	err     error
	classes map[string]string // GatewayClass -> controllerName
}

// gatewayKinds returns the kinds of the routes that the cluster has in the version v1 (nil without the Gateway API).
func (o *Operator) gatewayKinds(ctx context.Context) ([]string, error) {
	var list struct {
		Resources []struct {
			Name string `json:"name"`
		} `json:"resources"`
	}
	if err := o.api.Get(ctx, gatewayAPI, &list); err != nil {
		if k8sapi.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	have := func(n string) bool {
		return slices.ContainsFunc(list.Resources, func(r struct {
			Name string `json:"name"`
		}) bool {
			return r.Name == n
		})
	}
	if !have("gateways") || !have("gatewayclasses") {
		return nil, nil
	}
	var out []string
	for _, k := range routeKinds {
		if have(k.resource) {
			out = append(out, k.resource)
		}
	}
	return out, nil
}

// gatewayRoutes reads the routes of the kinds of the cluster (one time in a reconcile).
func (o *Operator) gatewayRoutes(ctx context.Context) *gatewayState {
	if o.gw != nil {
		return o.gw
	}
	st := &gatewayState{classes: map[string]string{}}
	o.gw = st
	kinds, err := o.gatewayKinds(ctx)
	if err != nil {
		st.err = fmt.Errorf("the Gateway API: %w", err)
		return st
	}
	if o.runCtx != nil {
		o.watchGateway(o.runCtx, kinds)
	}
	for _, k := range routeKinds {
		if !slices.Contains(kinds, k.resource) {
			continue
		}
		for _, path := range o.routePaths(k.resource) {
			var list struct {
				Items []*Route `json:"items"`
			}
			if err := o.api.Get(ctx, path, &list); err != nil {
				st.err = fmt.Errorf("the %s: %w", k.resource, err)
				return st
			}
			for _, r := range list.Items {
				if r.Metadata.DeletionTime == nil {
					r.Kind = k.kind
					st.routes = append(st.routes, r)
				}
			}
		}
	}
	return st
}

// routePaths returns the collections of a kind of routes: all namespaces, or the namespaces of the configuration.
func (o *Operator) routePaths(resource string) []string {
	if len(o.cfg.Namespaces) == 0 {
		return []string{gatewayAPI + "/" + resource}
	}
	var out []string
	for _, ns := range o.cfg.Namespaces {
		out = append(out, gatewayAPI+"/namespaces/"+ns+"/"+resource)
	}
	return out
}

// routeEvent is an Event for a route (plan 59 §3.4): only the reasons of the plan, with the names of the route.
type routeEvent struct {
	route  *Route
	reason string
	names  []string
}

// routeResult is the result of the routes of a Gateway for one Service.
type routeResult struct {
	names   []*raftv1.K8SExtraName
	outside []string          // the names outside the zone
	events  []routeEvent      // the Events that the operator knows before the request
	byKey   map[string]*Route // <namespace>/<kind>/<name> -> route
}

// routeNames returns the names of the routes of the Gateway of link that the controller of its GatewayClass accepted
// (plan 59 §3.4).
func (o *Operator) routeNames(ctx context.Context, link *gatewayLink, zone string) (*routeResult, error) {
	res := &routeResult{byKey: map[string]*Route{}}
	st := o.gatewayRoutes(ctx)
	if st.err != nil {
		return nil, st.err
	}
	var gw Gateway
	if err := o.api.Get(ctx, gatewayAPI+"/namespaces/"+link.namespace+"/gateways/"+link.name, &gw); err != nil {
		if k8sapi.IsNotFound(err) {
			return res, nil
		}
		return nil, fmt.Errorf("the Gateway %s/%s: %w", link.namespace, link.name, err)
	}
	controller, ok := st.classes[gw.Spec.GatewayClassName]
	if !ok {
		var class struct {
			Spec struct {
				ControllerName string `json:"controllerName"`
			} `json:"spec"`
		}
		if err := o.api.Get(ctx, gatewayAPI+"/gatewayclasses/"+gw.Spec.GatewayClassName, &class); err != nil &&
			!k8sapi.IsNotFound(err) {
			return nil, fmt.Errorf("the GatewayClass %s: %w", gw.Spec.GatewayClassName, err)
		}
		controller = class.Spec.ControllerName
		st.classes[gw.Spec.GatewayClassName] = controller
	}
	if controller == "" {
		return res, nil
	}
	routes := slices.Clone(st.routes)
	// The oldest route first: of two routes with the same name, the older one gives it.
	slices.SortStableFunc(routes, func(a, b *Route) int {
		return cmp.Or(a.Metadata.Created.Compare(b.Metadata.Created), strings.Compare(a.Metadata.Namespace,
			b.Metadata.Namespace), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Metadata.Name, b.Metadata.Name))
	})
	seen := map[string]bool{}
	for _, r := range routes {
		hosts, wildcards := routeHosts(r, &gw, link, controller)
		if len(hosts) == 0 && len(wildcards) == 0 {
			continue
		}
		res.byKey[r.Metadata.Namespace+"/"+r.object()] = r
		if len(wildcards) > 0 {
			res.events = append(res.events, routeEvent{route: r, reason: "WildcardInRoute", names: wildcards})
		}
		var out, dup []string
		for _, h := range hosts {
			rel, ok := strings.CutSuffix(h, "."+zone)
			if !ok || rel == "" || zone == "" {
				out = append(out, h)
				if !slices.Contains(res.outside, h) {
					res.outside = append(res.outside, h)
				}
				continue
			}
			if seen[rel] {
				dup = append(dup, h)
				continue
			}
			seen[rel] = true
			res.names = append(res.names, &raftv1.K8SExtraName{Name: rel, SourceKind: "route",
				SourceNamespace: r.Metadata.Namespace, SourceObject: r.object()})
		}
		if len(out) > 0 {
			res.events = append(res.events, routeEvent{route: r, reason: "NameOutsideZone", names: out})
		}
		if len(dup) > 0 { // S-351: a name of another route is "not permitted", as each conflict
			res.events = append(res.events, routeEvent{route: r, reason: "NameNotPermitted", names: dup})
		}
	}
	return res, nil
}

// routeHosts returns the host names of a route for the Gateway (plan 59 §3.4): the names of the route that match a
// listener (with a wildcard on one side, the more specific name), or the host name of the listener for a route
// without names; wildcards are the wildcard names of the route (they give no name).
func routeHosts(r *Route, gw *Gateway, link *gatewayLink, controller string) (hosts, wildcards []string) {
	var protocols []string
	for _, k := range routeKinds {
		if k.kind == r.Kind {
			protocols = k.protocols
		}
	}
	var listeners []Listener
	for _, p := range r.Spec.ParentRefs {
		if !p.gateway(r.Metadata.Namespace, link.namespace, link.name) || !r.accepted(p, controller) {
			continue
		}
		for _, l := range gw.Spec.Listeners {
			if (p.SectionName == "" || p.SectionName == l.Name) && (p.Port == 0 || p.Port == l.Port) &&
				slices.Contains(protocols, l.Protocol) && !slices.Contains(listeners, l) {
				listeners = append(listeners, l)
			}
		}
	}
	if len(listeners) == 0 {
		return nil, nil
	}
	add := func(h string) {
		if !slices.Contains(hosts, h) {
			hosts = append(hosts, h)
		}
	}
	for _, h := range r.Spec.Hostnames {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if strings.HasPrefix(h, "*") {
			if !slices.Contains(wildcards, h) {
				wildcards = append(wildcards, h)
			}
			continue
		}
		for _, l := range listeners {
			lh := strings.ToLower(l.Hostname)
			switch {
			case lh == "" || lh == h:
				add(h)
			case strings.HasPrefix(lh, "*.") && strings.HasSuffix(h, lh[1:]) && len(h) > len(lh)-1:
				add(h)
			}
		}
	}
	if len(r.Spec.Hostnames) == 0 {
		for _, l := range listeners {
			if lh := strings.ToLower(l.Hostname); lh != "" && !strings.HasPrefix(lh, "*") {
				add(lh)
			}
		}
	}
	slices.Sort(hosts)
	return hosts, wildcards
}

// resultEvents returns the Events of the results of the names of the routes (plan 59 §3.4): one neutral reason for
// a name that is not permitted or not free (S-351).
func resultEvents(results []*raftv1.K8SExtraName, result func(*raftv1.K8SExtraName) (string, string),
	byKey map[string]*Route, zone string) []routeEvent {
	var out []routeEvent
	idx := map[string]int{}
	for _, n := range results {
		if n.GetSourceKind() != "route" {
			continue
		}
		r := byKey[n.GetSourceNamespace()+"/"+n.GetSourceObject()]
		res, reason := result(n)
		if r == nil || res == "applied" || res == "" {
			continue
		}
		switch reason {
		case "NamePending", "LimitReached":
		default:
			reason = "NameNotPermitted"
		}
		k := n.GetSourceNamespace() + "/" + n.GetSourceObject() + "/" + reason
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, routeEvent{route: r, reason: reason})
		}
		out[i].names = append(out[i].names, n.GetName()+"."+zone)
	}
	return out
}

// eventText is the message of an Event of a route.
func eventText(reason string, names []string) string {
	text := map[string]string{
		"NameNotPermitted": "the names are not in the scope of the namespace, or are not free",
		"NameOutsideZone":  "the names are not in the zone of the network",
		"NamePending":      "the names wait for the approval of an admin",
		"WildcardInRoute":  "a route gives no wildcard name; use the annotation " + annHostnames + " of the Service",
		"LimitReached":     "the names are over the limit of the names",
	}[reason]
	return fmt.Sprintf("%s: %s", text, strings.Join(names, ", "))
}

// writeEvents writes the Events of the routes (plan 59 §3.4). The same Event of a route is written again only after
// eventInterval.
func (o *Operator) writeEvents(ctx context.Context, evs []routeEvent) error {
	var errs []error
	// S-446 (SR-2026-12-19): a key older than eventInterval has no use (the Event is written again), so it goes; else a
	// route whose names change in a loop grows the map for ever.
	o.mu.Lock()
	maps.DeleteFunc(o.events, func(_ string, last time.Time) bool { return o.now().Sub(last) >= eventInterval })
	o.mu.Unlock()
	for _, ev := range evs {
		r := ev.route
		msg := eventText(ev.reason, ev.names)
		sum := sha256.Sum256([]byte(r.Metadata.UID + "\x00" + ev.reason + "\x00" + msg))
		key := hex.EncodeToString(sum[:8])
		now := o.now()
		o.mu.Lock()
		last, ok := o.events[key]
		if !ok || now.Sub(last) >= eventInterval {
			o.events[key] = now
		}
		o.mu.Unlock()
		if ok && now.Sub(last) < eventInterval {
			continue
		}
		ts := now.UTC().Format(time.RFC3339)
		name := fmt.Sprintf("%s.%s%x", r.Metadata.Name, key, now.UnixNano()&0xffff)
		if len(name) > 253 {
			name = name[len(name)-253:]
		}
		ev := map[string]any{"apiVersion": "v1", "kind": "Event",
			"metadata": map[string]any{"name": strings.TrimLeft(name, ".-"), "namespace": r.Metadata.Namespace},
			"involvedObject": map[string]any{"apiVersion": gatewayGroup + "/v1", "kind": r.Kind,
				"namespace": r.Metadata.Namespace, "name": r.Metadata.Name, "uid": r.Metadata.UID},
			"reason": ev.reason, "message": msg, "type": "Warning", "count": 1,
			"firstTimestamp": ts, "lastTimestamp": ts, "source": map[string]any{"component": managedBy}}
		if err := o.api.Create(ctx, "/api/v1/namespaces/"+r.Metadata.Namespace+"/events", ev, nil); err != nil {
			errs = append(errs, fmt.Errorf("the Event %s of %s/%s: %w", ev["reason"], r.Metadata.Namespace,
				r.object(), err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%d Events: %w", len(errs), errs[0])
	}
	return nil
}

// watchGateway triggers a reconcile at each change of a Gateway or a route (when the Gateway API is on).
func (o *Operator) watchGateway(ctx context.Context, kinds []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.watched == nil {
		o.watched = map[string]bool{}
	}
	for _, res := range append([]string{"gateways"}, kinds...) {
		for _, path := range o.routePaths(res) {
			if !o.watched[path] {
				o.watched[path] = true
				go o.watch(ctx, path)
			}
		}
	}
}
