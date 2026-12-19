package k8soperator

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/k8sapi"
)

const egController = "gateway.envoyproxy.io/gatewayclass-controller"

func (k *fakeKube) put(path string, o map[string]any) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.objects[path] = o
}

// addRoute adds a route; accepted is the controller and the generation of the condition Accepted of each parent.
func (k *fakeKube) addRoute(resource, kind, ns, name string, gen int64, created time.Time, parents []map[string]any,
	hosts []string, controller string, observed int64) {
	var st []any
	for _, p := range parents {
		st = append(st, map[string]any{"parentRef": p, "controllerName": controller,
			"conditions": []any{map[string]any{"type": "Accepted", "status": "True", "observedGeneration": observed,
				"reason": "Accepted", "lastTransitionTime": created.Format(time.RFC3339)}}})
	}
	k.put(gatewayAPI+"/namespaces/"+ns+"/"+resource+"/"+name, map[string]any{"apiVersion": gatewayGroup + "/v1",
		"kind": kind, "metadata": map[string]any{"name": name, "namespace": ns, "uid": "uid-" + ns + "-" + name,
			"generation": gen, "creationTimestamp": created.Format(time.RFC3339)},
		"spec": map[string]any{"parentRefs": parents, "hostnames": hosts}, "status": map[string]any{"parents": st}})
}

// events returns the reasons and messages of the Events of a namespace, sorted.
func (k *fakeKube) events(ns string) []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for p, o := range k.objects {
		if strings.HasPrefix(p, "/api/v1/namespaces/"+ns+"/events/") {
			inv := o["involvedObject"].(map[string]any)
			out = append(out, fmt.Sprintf("%s/%s %s: %s", inv["kind"], inv["name"], o["reason"], o["message"]))
		}
	}
	slices.Sort(out)
	return out
}

func (k *fakeKube) clearEvents() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for p := range k.objects {
		if strings.Contains(p, "/events/") {
			delete(k.objects, p)
		}
	}
}

func (k *fakeKube) setLabels(ns, name string, labels map[string]string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.services[ns+"/"+name].Metadata.Labels = labels
}

// pubOf returns the applied request of the Service ns/svc.
func (m *fakeMagrathea) pubOf(ns, svc string) *raftv1.PublishService {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.pubs {
		if p.GetPublication().GetNamespace() == ns && p.GetPublication().GetService() == svc {
			return p.GetPublication()
		}
	}
	return nil
}

func namesText(p *raftv1.PublishService) []string {
	var out []string
	for _, n := range p.GetNames() {
		out = append(out, n.GetName()+" "+n.GetSourceKind()+":"+n.GetSourceNamespace()+"/"+n.GetSourceObject())
	}
	return out
}

// TestGatewayRoutes (plan 59 §3.2, §3.4): the Service of a Gateway in a controller namespace has the scope of the
// namespace of the Gateway and the names of the routes that the controller of the GatewayClass accepted for the
// current generation; the authors of the routes get Events with one neutral reason.
func TestGatewayRoutes(t *testing.T) {
	kube, mg := newFakeKube(), newFakeMagrathea()
	mg.zone = "home.internal"
	mg.cluster.GatewayApi = "on"
	mg.cluster.Namespaces = []*raftv1.K8SNamespace{{Namespace: "gw-system", Kind: "controller"},
		{Namespace: "team-a"}, {Namespace: "team-b", Kind: "routes"}}
	srv := httptest.NewServer(kube)
	defer srv.Close()
	cfg := testConfig(t)
	cfg.Gateway.API = true
	o, err := New(cfg, &k8sapi.Client{Base: srv.URL, HTTP: srv.Client()}, mg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	o.now = func() time.Time { return now }
	o.lookup = func(string) ([]netip.Addr, error) { return nil, fmt.Errorf("no DNS") }
	step := func(d time.Duration) {
		t.Helper()
		now = now.Add(d)
		if err := o.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	// The discovery: the cluster has the HTTPRoute and the GRPCRoute in v1, not the TLSRoute.
	kube.put(gatewayAPI, map[string]any{"resources": []any{map[string]any{"name": "gateways"},
		map[string]any{"name": "gatewayclasses"}, map[string]any{"name": "httproutes"}, map[string]any{"name": "grpcroutes"}}})
	kube.put(gatewayAPI+"/gatewayclasses/eg", map[string]any{"spec": map[string]any{"controllerName": egController}})
	kube.put(gatewayAPI+"/namespaces/team-a/gateways/web", map[string]any{
		"metadata": map[string]any{"name": "web", "namespace": "team-a"},
		"spec": map[string]any{"gatewayClassName": "eg", "listeners": []any{
			map[string]any{"name": "http", "port": 80, "protocol": "HTTP"},
			map[string]any{"name": "apps", "port": 443, "protocol": "HTTPS", "hostname": "*.apps.prod.home.internal"},
			map[string]any{"name": "docs", "port": 8080, "protocol": "HTTP", "hostname": "docs.prod.home.internal"},
			map[string]any{"name": "tls", "port": 8443, "protocol": "TLS", "hostname": "tls.prod.home.internal"}}}})
	web := map[string]any{"name": "web", "namespace": "team-a"}
	section := func(s string) map[string]any {
		return map[string]any{"name": "web", "namespace": "team-a", "sectionName": s}
	}
	t0 := now.Add(-time.Hour)
	ps := []map[string]any{web}
	kube.addRoute("httproutes", "HTTPRoute", "team-a", "wiki", 1, t0, []map[string]any{{"name": "web"}},
		[]string{"wiki.apps.prod.home.internal"}, egController, 1)
	kube.addRoute("httproutes", "HTTPRoute", "team-b", "shop", 1, t0, ps,
		[]string{"Shop.apps.prod.home.internal.", "*.shop.apps.prod.home.internal", "shop.example.org"}, egController, 1)
	kube.addRoute("httproutes", "HTTPRoute", "team-b", "other", 1, t0, ps, []string{"other.apps.prod.home.internal"},
		"example.com/other-controller", 1)
	kube.addRoute("httproutes", "HTTPRoute", "team-b", "stale", 2, t0, ps, []string{"stale.apps.prod.home.internal"},
		egController, 1)
	kube.addRoute("grpcroutes", "GRPCRoute", "team-b", "docs", 1, t0, []map[string]any{section("docs")}, nil,
		egController, 1)
	kube.addRoute("httproutes", "HTTPRoute", "team-b", "taken", 1, t0, ps, []string{"taken.apps.prod.home.internal"},
		egController, 1)
	kube.addRoute("httproutes", "HTTPRoute", "team-b", "ask", 1, t0, ps, []string{"ask.apps.prod.home.internal"},
		egController, 1)
	kube.addRoute("httproutes", "HTTPRoute", "team-b", "dup", 1, t0.Add(time.Minute), ps,
		[]string{"wiki.apps.prod.home.internal"}, egController, 1)
	kube.addRoute("httproutes", "HTTPRoute", "team-b", "othergw", 1, t0,
		[]map[string]any{{"name": "web2", "namespace": "team-a"}}, []string{"o.apps.prod.home.internal"}, egController, 1)
	// The listener tls is not for an HTTPRoute: a route without names gets no name of it.
	kube.addRoute("httproutes", "HTTPRoute", "team-b", "notls", 1, t0, []map[string]any{section("tls")}, nil,
		egController, 1)
	kube.addRoute("tlsroutes", "TLSRoute", "team-b", "tls", 1, t0, []map[string]any{section("tls")}, nil,
		egController, 1)

	// A Service of the controller namespace without the labels: not published.
	kube.addService("gw-system", "envoy-web", "svc-1", map[string]string{annHostnames: "front.apps.prod.home.internal"},
		ServicePort{Port: 443})
	step(0)
	if c := condition(kube.service("gw-system", "envoy-web"), "Ready"); c == nil || c.Reason != "GatewayRequired" {
		t.Fatalf("without the labels: %+v", c)
	}
	if s := mg.takeSubmits(); len(s) != 0 {
		t.Errorf("submits without the labels: %v", s)
	}

	// With the labels of Envoy Gateway: the scope of team-a, the names of the annotation and of the routes.
	kube.setLabels("gw-system", "envoy-web", map[string]string{defGatewayNameLabel: "web",
		defGatewayNamespaceLabel: "team-a"})
	step(time.Minute)
	p := mg.pubOf("gw-system", "envoy-web")
	if p == nil {
		t.Fatalf("no publication: %v", mg.takeSubmits())
	}
	want := []string{
		"ask.apps.prod route:team-b/HTTPRoute/ask",
		"docs.prod route:team-b/GRPCRoute/docs",
		"front.apps.prod service:team-a/envoy-web",
		"shop.apps.prod route:team-b/HTTPRoute/shop",
		"taken.apps.prod route:team-b/HTTPRoute/taken",
		"wiki.apps.prod route:team-a/HTTPRoute/wiki",
	}
	if got := namesText(p); !slices.Equal(got, want) || p.GetSourceNamespace() != "team-a" {
		t.Errorf("the names (source namespace %q):\n%s\nwant\n%s", p.GetSourceNamespace(), strings.Join(got, "\n"),
			strings.Join(want, "\n"))
	}
	step(time.Minute) // the results of the names: the Events
	wantEv := []string{
		"HTTPRoute/ask NamePending: the names wait for the approval of an admin: ask.apps.prod.home.internal",
		"HTTPRoute/dup NameNotPermitted: the names are not in the scope of the namespace, or are not free: " +
			"wiki.apps.prod.home.internal",
		"HTTPRoute/shop NameOutsideZone: the names are not in the zone of the network: shop.example.org",
		"HTTPRoute/shop WildcardInRoute: a route gives no wildcard name; use the annotation magrathea.io/hostnames " +
			"of the Service: *.shop.apps.prod.home.internal",
		"HTTPRoute/taken NameNotPermitted: the names are not in the scope of the namespace, or are not free: " +
			"taken.apps.prod.home.internal",
	}
	if got := kube.events("team-b"); !slices.Equal(got, wantEv) {
		t.Errorf("the Events:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantEv, "\n"))
	}
	if got := kube.events("team-a"); len(got) != 0 {
		t.Errorf("the Events of team-a: %v", got)
	}
	svc := kube.service("gw-system", "envoy-web")
	for typ, text := range map[string]string{"NameOutsideZone": "shop.example.org", "NamePending": "ask.apps",
		"NameNotPermitted": "taken.apps"} {
		if c := condition(svc, typ); c == nil || c.Status != "True" || !strings.Contains(c.Message, text) {
			t.Errorf("the condition %s: %+v", typ, c)
		}
	}
	// The same Events are not written again before an hour.
	kube.clearEvents()
	step(o.cfg.Resync)
	if got := kube.events("team-b"); len(got) != 0 {
		t.Errorf("the Events again: %v", got)
	}

	// gateway_api off in the cluster object: no names of the routes (after the delay of the names).
	mg.mu.Lock()
	mg.cluster.GatewayApi = "off"
	mg.mu.Unlock()
	mg.takeSubmits()
	step(o.cfg.Resync)
	step(namesDelay)
	if got := namesText(mg.pubOf("gw-system", "envoy-web")); !slices.Equal(got,
		[]string{"front.apps.prod service:team-a/envoy-web"}) {
		t.Errorf("the names with gateway_api off: %v", got)
	}
}

// TestGatewayLink (plan 59 §3.2, §3.4): the labels count only in a controller namespace or for a Gateway of the same
// namespace; the annotation magrathea.io/gateway names a Gateway of the namespace of the Service.
func TestGatewayLink(t *testing.T) {
	o := &Operator{cfg: testConfig(t)}
	c := &raftv1.PutK8SCluster{Namespaces: []*raftv1.K8SNamespace{{Namespace: "*"}, {Namespace: "gw", Kind: "controller"},
		{Namespace: "team-a"}}}
	labels := func(ns, name string) map[string]string {
		return map[string]string{defGatewayNameLabel: name, defGatewayNamespaceLabel: ns}
	}
	for _, tc := range []struct {
		ns       string
		labels   map[string]string
		ann      string
		want     string
		required bool
	}{
		{"gw", labels("team-a", "web"), "", "team-a/web", true},
		{"gw", nil, "web", "", true},                       // the annotation does not count in a controller namespace
		{"gw", labels("gw", "web"), "", "", true},          // a Gateway of the controller namespace itself
		{"gw", labels("Team-A", "web"), "", "", true},      // not a name of Kubernetes
		{"team-a", labels("team-b", "web"), "", "", false}, // false labels outside a controller namespace
		{"team-a", labels("team-a", "web"), "", "team-a/web", false},
		{"team-a", nil, "web", "team-a/web", false},
		{"other", labels("team-b", "web"), "web", "other/web", false},
	} {
		svc := &Service{Metadata: k8sapi.ObjectMeta{Namespace: tc.ns, Name: "s", Labels: tc.labels,
			Annotations: map[string]string{annGateway: tc.ann}}}
		link, required := o.gatewayOf(c, svc)
		got := ""
		if link != nil {
			got = link.namespace + "/" + link.name
		}
		if got != tc.want || required != tc.required {
			t.Errorf("%s %v %q: %q %v, want %q %v", tc.ns, tc.labels, tc.ann, got, required, tc.want, tc.required)
		}
	}
}

// TestRouteHosts (plan 59 §3.4): the match of the host names of a route with the listeners.
func TestRouteHosts(t *testing.T) {
	gw := &Gateway{}
	gw.Spec.Listeners = []Listener{{Name: "any", Port: 80, Protocol: "HTTP"},
		{Name: "apps", Port: 443, Protocol: "HTTPS", Hostname: "*.apps.example.org"},
		{Name: "one", Port: 444, Protocol: "HTTPS", Hostname: "one.example.org"},
		{Name: "tls", Port: 8443, Protocol: "TLS", Hostname: "tls.example.org"}}
	link := &gatewayLink{namespace: "gw", name: "web"}
	route := func(kind string, section string, hosts ...string) *Route {
		r := &Route{Kind: kind}
		r.Metadata.Namespace, r.Metadata.Generation = "team", 3
		p := ParentRef{Namespace: "gw", Name: "web", SectionName: section}
		r.Spec.ParentRefs, r.Spec.Hostnames = []ParentRef{p}, hosts
		r.Status.Parents = append(r.Status.Parents, struct {
			ParentRef      ParentRef   `json:"parentRef"`
			ControllerName string      `json:"controllerName"`
			Conditions     []Condition `json:"conditions"`
		}{p, "c", []Condition{{Type: "Accepted", Status: "True", ObservedGeneration: 3}}})
		return r
	}
	for _, tc := range []struct {
		r          *Route
		hosts, wcs string
	}{
		{route("HTTPRoute", "apps", "a.apps.example.org", "a.b.apps.example.org", "apps.example.org", "x.org"),
			"a.apps.example.org a.b.apps.example.org", ""},
		{route("HTTPRoute", "", "x.org"), "x.org", ""}, // the listener any
		{route("HTTPRoute", "one"), "one.example.org", ""},
		{route("HTTPRoute", "apps"), "", ""}, // a wildcard listener gives no name alone
		{route("HTTPRoute", ""), "one.example.org", ""},
		{route("HTTPRoute", "tls"), "", ""},
		{route("TLSRoute", ""), "tls.example.org", ""},
		{route("HTTPRoute", "", "*.apps.example.org", "*"), "", "*.apps.example.org *"},
	} {
		h, w := routeHosts(tc.r, gw, link, "c")
		if strings.Join(h, " ") != tc.hosts || strings.Join(w, " ") != tc.wcs {
			t.Errorf("%s %v %v: %v %v, want %q %q", tc.r.Kind, tc.r.Spec.ParentRefs, tc.r.Spec.Hostnames, h, w,
				tc.hosts, tc.wcs)
		}
	}
	// Another controller, an old generation, another Gateway, a parent of another group.
	r := route("HTTPRoute", "", "x.org")
	if h, _ := routeHosts(r, gw, link, "other"); h != nil {
		t.Errorf("another controller: %v", h)
	}
	r.Metadata.Generation = 4
	if h, _ := routeHosts(r, gw, link, "c"); h != nil {
		t.Errorf("an old generation: %v", h)
	}
	r = route("HTTPRoute", "", "x.org")
	if h, _ := routeHosts(r, gw, &gatewayLink{namespace: "gw", name: "web2"}, "c"); h != nil {
		t.Errorf("another Gateway: %v", h)
	}
	g := "example.com"
	r.Spec.ParentRefs[0].Group = &g
	if h, _ := routeHosts(r, gw, link, "c"); h != nil {
		t.Errorf("a parent of another group: %v", h)
	}
}

// TestStatusHostname: the hostname of status.loadBalancer.ingress is the first name without a wildcard (the API
// server refuses a wildcard there); no hostname when all names are wildcards.
func TestStatusHostname(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  string
	}{
		{[]string{"*.wild.prod.home.internal", "envoy-web.gw.prod.home.internal"}, "envoy-web.gw.prod.home.internal"},
		{[]string{"a.home.internal"}, "a.home.internal"},
		{[]string{"*.wild.prod.home.internal"}, ""},
		{nil, ""},
	} {
		if got := statusHostname(tc.names); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.names, got, tc.want)
		}
	}
}

// TestEventKeysPruned (S-446, SR-2026-12-19): the operator keeps the key of an Event only for eventInterval, so a
// route whose names change in a loop does not grow the memory of the operator for ever.
func TestEventKeysPruned(t *testing.T) {
	kube := newFakeKube()
	srv := httptest.NewServer(kube)
	defer srv.Close()
	o, err := New(testConfig(t), &k8sapi.Client{Base: srv.URL, HTTP: srv.Client()}, newFakeMagrathea(),
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	o.now = func() time.Time { return now }
	r := &Route{Kind: "HTTPRoute"}
	r.Metadata.Name, r.Metadata.Namespace, r.Metadata.UID = "web", "team-a", "uid-1"
	for i := range 50 {
		_ = o.writeEvents(context.Background(), []routeEvent{{route: r, reason: "NameOutsideZone",
			names: []string{fmt.Sprintf("n%d.example.com", i)}}})
	}
	now = now.Add(eventInterval + time.Second)
	_ = o.writeEvents(context.Background(), []routeEvent{{route: r, reason: "NameOutsideZone",
		names: []string{"last.example.com"}}})
	if len(o.events) != 1 {
		t.Errorf("%d Event keys after eventInterval, want 1", len(o.events))
	}
}
