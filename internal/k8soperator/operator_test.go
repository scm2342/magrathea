package k8soperator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/k8sapi"
	"github.com/scm2342/magrathea/internal/k8sproxy"
	"google.golang.org/protobuf/proto"
)

// fakeKube is the API server of a cluster: the objects by path, the Services and the proxy pods.
type fakeKube struct {
	mu       sync.Mutex
	objects  map[string]map[string]any // path (without the query) -> object
	services map[string]*Service       // ns/name
	ready    map[string]bool           // publication ID -> the proxy pod is ready
	writes   []string                  // the method and the path of each write
	uid      int
}

func newFakeKube() *fakeKube {
	return &fakeKube{objects: map[string]map[string]any{}, services: map[string]*Service{}, ready: map[string]bool{}}
}

func (k *fakeKube) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	path := r.URL.Path
	write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	if r.Method != http.MethodGet {
		k.writes = append(k.writes, r.Method+" "+path)
	}
	switch {
	case r.Method == http.MethodGet && path == "/api/v1/services":
		var items []*Service
		for _, s := range k.services {
			items = append(items, s)
		}
		write(map[string]any{"metadata": map[string]any{"resourceVersion": "1"}, "items": items})
	case r.Method == http.MethodGet && path == "/openid/v1/jwks":
		// As the API server: the key set only for the media type application/jwk-set+json (k3s answers 406 else).
		if !strings.Contains(r.Header.Get("Accept"), "application/jwk-set+json") {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		write(map[string]any{"keys": []any{map[string]any{"kid": "k1"}, map[string]any{"kid": "k2"}}})
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/serviceaccounts"):
		var items []any
		for p, o := range k.objects {
			if strings.HasPrefix(p, path+"/") {
				items = append(items, o)
			}
		}
		write(map[string]any{"items": items})
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/pods"):
		var items []any
		for id, ok := range k.ready {
			st := "False"
			if ok {
				st = "True"
			}
			items = append(items, map[string]any{"metadata": map[string]any{"labels": map[string]any{labelPublication: id}},
				"status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": st}}}})
		}
		write(map[string]any{"items": items})
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/endpointslices"):
		write(map[string]any{"items": []any{}})
	case r.Method == http.MethodPatch && strings.HasSuffix(path, "/status"):
		var body struct {
			Status json.RawMessage `json:"status"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		parts := strings.Split(path, "/") // /api/v1/namespaces/<ns>/services/<name>/status
		s := k.services[parts[4]+"/"+parts[6]]
		if s == nil {
			http.NotFound(w, r)
			return
		}
		_ = json.Unmarshal(body.Status, &s.Status)
		write(s)
	case r.Method == http.MethodPatch:
		if ct := r.Header.Get("Content-Type"); ct != "application/apply-patch+yaml" || r.URL.Query().Get("fieldManager") != k8sapi.FieldManager {
			http.Error(w, "not an apply: "+ct, http.StatusBadRequest)
			return
		}
		var o map[string]any
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &o); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		meta := o["metadata"].(map[string]any)
		if old, ok := k.objects[path]; ok {
			meta["uid"] = old["metadata"].(map[string]any)["uid"]
		} else {
			k.uid++
			meta["uid"] = fmt.Sprintf("uid-%d", k.uid)
		}
		k.objects[path] = o
		write(o)
	case r.Method == http.MethodPost:
		var o map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &o)
		p := path + "/" + o["metadata"].(map[string]any)["name"].(string)
		if _, ok := k.objects[p]; ok {
			w.WriteHeader(http.StatusConflict)
			write(map[string]any{"message": "exists"})
			return
		}
		k.objects[p] = o
		write(o)
	case r.Method == http.MethodDelete:
		o, ok := k.objects[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		delete(k.objects, path)
		// The garbage collector: the objects that the deleted object owns.
		uid := o["metadata"].(map[string]any)["uid"]
		for p, x := range k.objects {
			refs, _ := x["metadata"].(map[string]any)["ownerReferences"].([]any)
			for _, ref := range refs {
				if ref.(map[string]any)["uid"] == uid {
					delete(k.objects, p)
				}
			}
		}
		write(map[string]any{})
	case r.Method == http.MethodGet && strings.HasPrefix(path, gatewayAPI+"/") && strings.Count(path, "/") == 4:
		// A list of a kind of the Gateway API in all namespaces: /apis/gateway.networking.k8s.io/v1/<resource>.
		res := path[len(gatewayAPI)+1:]
		items := []any{}
		for p, o := range k.objects {
			parts := strings.Split(p, "/") // /apis/<group>/v1/namespaces/<ns>/<resource>/<name>
			if len(parts) == 8 && strings.HasPrefix(p, gatewayAPI+"/namespaces/") && parts[6] == res {
				items = append(items, o)
			}
		}
		write(map[string]any{"metadata": map[string]any{"resourceVersion": "1"}, "items": items})
	case r.Method == http.MethodGet && k.objects[path] != nil:
		write(k.objects[path])
	default:
		http.NotFound(w, r)
	}
}

func (k *fakeKube) takeWrites() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	w := k.writes
	k.writes = nil
	return w
}

func (k *fakeKube) service(ns, name string) *Service {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.services[ns+"/"+name]
}

func (k *fakeKube) object(path string) map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.objects[path]
}

func (k *fakeKube) addService(ns, name, uid string, ann map[string]string, ports ...ServicePort) {
	k.mu.Lock()
	defer k.mu.Unlock()
	s := &Service{Metadata: k8sapi.ObjectMeta{Namespace: ns, Name: name, UID: uid, Annotations: ann, Generation: 1}}
	s.Spec.Type, s.Spec.LoadBalancerClass, s.Spec.ClusterIP = "LoadBalancer", Class, "10.43.0.10"
	s.Spec.Selector = map[string]string{"app": name}
	off := false
	s.Spec.AllocateLoadBalancerNodePorts = &off
	s.Spec.Ports = ports
	k.services[ns+"/"+name] = s
}

// fakeMagrathea is the state of the server nodes for one cluster.
type fakeMagrathea struct {
	mu         sync.Mutex
	cluster    *raftv1.PutK8SCluster
	pubs       map[string]*apiv1.K8SPublication // by ID
	pending    map[string]string                // ns/svc -> reason
	gets       int
	zone       string
	submits    []string
	lastKeyIDs []string
	manifests  []*signv1.Signed // the manifest chain of GetCluster
}

func newFakeMagrathea() *fakeMagrathea {
	return &fakeMagrathea{cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod", Audience: "magrathea:net_1",
		ProxyNamespace: "magrathea-system", ProxyKeys: "memory", Publish: "auto"},
		pubs: map[string]*apiv1.K8SPublication{}, pending: map[string]string{}}
}

func (m *fakeMagrathea) GetCluster(_ context.Context, keyIDs []string) (*apiv1.K8SServiceGetClusterResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets++
	if keyIDs != nil {
		m.lastKeyIDs = keyIDs
	}
	r := &apiv1.K8SServiceGetClusterResponse{Cluster: proto.CloneOf(m.cluster), Zone: m.zone, Manifests: m.manifests}
	for _, p := range m.pubs {
		r.Publications = append(r.Publications, proto.CloneOf(p))
	}
	for k, reason := range m.pending {
		ns, svc, _ := strings.Cut(k, "/")
		r.Pending = append(r.Pending, &apiv1.K8SPendingRequest{Namespace: ns, Service: svc, Reason: reason})
	}
	return r, nil
}

func (m *fakeMagrathea) Publish(_ context.Context, p *raftv1.PublishService) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.submits = append(m.submits, "publish "+p.GetNamespace()+"/"+p.GetService()+" "+p.GetShortName())
	for _, n := range p.GetNames() {
		m.submits[len(m.submits)-1] += " +" + n.GetName()
	}
	if p.GetShortName() == "forbidden" {
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf(
			"PublishService: NameNotPermitted: the short name forbidden is not in the scope of the namespace %s", p.GetNamespace()))
	}
	if p.GetService() == "clash" {
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf(
			"PublishService: NameConflict: the name clash.%s.prod is not free", p.GetNamespace()))
	}
	key := p.GetNamespace() + "/" + p.GetService()
	applied := proto.CloneOf(p)
	delete(m.pending, key)
	if p.GetZoneName() != "" {
		m.pending[key] = "NamePending"
		applied.ZoneName = ""
	}
	old := m.pubs[p.GetId()]
	pub := &apiv1.K8SPublication{Publication: applied, Names: []string{p.GetService() + "." + p.GetNamespace() + ".prod.home.internal"}}
	for _, n := range p.GetNames() { // a name that starts with "taken" is not free, with "ask" it waits
		r := &apiv1.K8SNameResult{Name: n, Result: "applied"}
		switch {
		case strings.HasPrefix(n.GetName(), "taken"):
			r.Result, r.Reason = "refused", "NameConflict"
		case strings.HasPrefix(n.GetName(), "ask"):
			r.Result, r.Reason = "waiting", "NamePending"
		}
		pub.NameResults = append(pub.NameResults, r)
	}
	if old != nil {
		pub.DeviceId, pub.Address4 = old.DeviceId, old.Address4
	}
	m.pubs[p.GetId()] = pub
	return nil
}

func (m *fakeMagrathea) Unpublish(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.submits = append(m.submits, "unpublish "+id)
	delete(m.pubs, id)
	return nil
}

func (m *fakeMagrathea) enroll(ns, svc string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, p := range m.pubs {
		if p.Publication.Namespace == ns && p.Publication.Service == svc {
			p.DeviceId, p.Address4 = "dev_"+svc, "10.87.0.17"
			return id
		}
	}
	return ""
}

func (m *fakeMagrathea) takeSubmits() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.submits
	m.submits = nil
	return s
}

func testConfig(t *testing.T) *Config {
	t.Helper()
	fp := strings.Repeat("ab", 32)
	c, err := ParseConfig([]byte("network:\n  id: net_1\n  fingerprint: " + fp + "\n  endpoints: [https://192.0.2.1:4433, https://node2.example.org:443]\n" +
		"  pins: [" + fp + "]\ncluster: k8c_1\nproxy:\n  image: ghcr.io/scm2342/magrathea-k8s@sha256:" + strings.Repeat("0", 64) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func condition(s *Service, typ string) *Condition {
	for i := range s.Status.Conditions {
		if s.Status.Conditions[i].Type == typ {
			return &s.Status.Conditions[i]
		}
	}
	return nil
}

// TestReconcile (plan 56 §6, §9.5, §10): a Service of the class gets a publication, a proxy and a status; the
// operator sends no request and writes no object while nothing changed; a refused short name publishes the Service
// without it; a new UID makes a new publication; the deletion of the Service removes the publication and the proxy.
func TestReconcile(t *testing.T) {
	kube, mg := newFakeKube(), newFakeMagrathea()
	srv := httptest.NewServer(kube)
	defer srv.Close()
	cfg := testConfig(t)
	o, err := New(cfg, &k8sapi.Client{Base: srv.URL, HTTP: srv.Client()}, mg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }
	o.lookup = func(string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil }
	ctx := context.Background()
	step := func(d time.Duration) {
		t.Helper()
		now = now.Add(d)
		if err := o.Reconcile(ctx); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
	}
	tcp := func(p int) ServicePort {
		return ServicePort{Protocol: "TCP", Port: p, TargetPort: json.RawMessage(`"http"`)}
	}
	kube.addService("tools", "gitlab", "svc-1", map[string]string{annGroups: "db, web,db", annHostname: "gitlab"}, tcp(443),
		ServicePort{Protocol: "UDP", Port: 53})
	other := &Service{Metadata: k8sapi.ObjectMeta{Namespace: "tools", Name: "other", UID: "svc-x"}}
	other.Spec.Type = "LoadBalancer"
	kube.services["tools/other"] = other

	// The first reconcile: the request; no proxy before the publication applies.
	step(0)
	if s := mg.takeSubmits(); len(s) != 1 || s[0] != "publish tools/gitlab gitlab" {
		t.Fatalf("submits %v", s)
	}
	if c := condition(kube.service("tools", "gitlab"), "Ready"); c == nil || c.Status != "False" || c.Reason != "Pending" {
		t.Errorf("Ready after the request: %+v", c)
	}
	if c := condition(kube.service("tools", "gitlab"), "ProtocolNotSupported"); c == nil || c.Status != "True" {
		t.Errorf("ProtocolNotSupported: %+v", c)
	}
	if len(kube.service("tools", "other").Status.Conditions) != 0 {
		t.Error("a Service of another class has a status")
	}
	var id string
	for pid, p := range mg.pubs {
		id = pid
		if p.Publication.GetServiceAccount() != proxyName(pid) || p.Publication.GetServiceAccountUid() == "" ||
			strings.Join(p.Publication.GetGroups(), ",") != "db,web" || len(p.Publication.GetPorts()) != 2 {
			t.Errorf("the publication %v", p.Publication)
		}
	}
	ns := "/api/v1/namespaces/magrathea-system"
	if kube.object("/apis/apps/v1/namespaces/magrathea-system/statefulsets/"+proxyName(id)) != nil {
		t.Error("a proxy before the publication applies")
	}

	// After a minute: GetCluster again (a request was sent); the proxy; the proxy has not enrolled yet.
	gets := mg.gets
	step(time.Minute)
	if mg.gets != gets+1 {
		t.Errorf("GetCluster after the request: %d calls", mg.gets-gets)
	}
	sts := kube.object("/apis/apps/v1/namespaces/magrathea-system/statefulsets/" + proxyName(id))
	cm := kube.object(ns + "/configmaps/" + proxyName(id))
	np := kube.object("/apis/networking.k8s.io/v1/namespaces/magrathea-system/networkpolicies/" + proxyName(id))
	if sts == nil || cm == nil || np == nil {
		t.Fatalf("the proxy objects: %v %v %v", sts != nil, cm != nil, np != nil)
	}
	pc, err := k8sproxy.ParseConfig([]byte(cm["data"].(map[string]any)[proxyConfigFile].(string)))
	if err != nil || pc.Publication != id || pc.Backend != "10.43.0.10" || pc.Keys != "memory" || len(pc.Ports) != 2 {
		t.Errorf("the configuration of the proxy: %+v %v", pc, err)
	}
	b, _ := json.Marshal(sts)
	for _, want := range []string{`"runAsNonRoot":true`, `"readOnlyRootFilesystem":true`, `"drop":["ALL"]`,
		`"automountServiceAccountToken":false`, `"audience":"magrathea:net_1"`, `"expirationSeconds":600`,
		`"replicas":1`, `"serviceAccountName":"` + proxyName(id) + `"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the StatefulSet has no %s", want)
		}
	}
	b, _ = json.Marshal(np)
	for _, want := range []string{`"podSelector":{"matchLabels":{"app":"gitlab"}}`, `"port":"http"`,
		`"cidr":"192.0.2.1/32"`, `"cidr":"198.51.100.7/32"`, `{"ports":[{"protocol":"UDP"}]}`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the NetworkPolicy has no %s: %s", want, b)
		}
	}
	if c := condition(kube.service("tools", "gitlab"), "Ready"); c == nil || c.Reason != "ProxyNotReady" {
		t.Errorf("Ready before the enrollment: %+v", c)
	}

	// The proxy enrolls and its pod is ready: Ready and the address.
	mg.enroll("tools", "gitlab")
	kube.ready[id] = true
	step(time.Minute)
	svc := kube.service("tools", "gitlab")
	if c := condition(svc, "Ready"); c == nil || c.Status != "True" {
		t.Errorf("Ready: %+v", c)
	}
	if in := svc.Status.LoadBalancer.Ingress; len(in) != 1 || in[0].IP != "10.87.0.17" || in[0].IPMode != "Proxy" ||
		in[0].Hostname != "gitlab.tools.prod.home.internal" {
		t.Errorf("the ingress %+v", in)
	}

	// Nothing changed: no request, no write, and GetCluster only at the resync.
	kube.takeWrites()
	gets = mg.gets
	step(time.Minute)
	step(time.Minute)
	if s, w := mg.takeSubmits(), kube.takeWrites(); len(s) != 0 || len(w) != 0 || mg.gets != gets {
		t.Errorf("a quiet reconcile: submits %v, writes %v, GetCluster %d", s, w, mg.gets-gets)
	}
	step(cfg.Resync)
	if mg.gets != gets+1 || len(mg.takeSubmits()) != 0 {
		t.Errorf("the resync: GetCluster %d", mg.gets-gets)
	}
	if strings.Join(mg.lastKeyIDs, ",") != "k1,k2" {
		t.Errorf("the key report %v", mg.lastKeyIDs)
	}
	// The operator runs in another namespace than the proxy namespace of the cluster object: an error.
	o.api.Namespace = "other"
	if err := o.Reconcile(ctx); err == nil || !strings.Contains(err.Error(), "proxy namespace") {
		t.Errorf("another namespace: %v", err)
	}
	o.api.Namespace = "magrathea-system"

	// A short name outside the scope: the publication without it, and the condition NameNotPermitted; once.
	kube.addService("web", "shop", "svc-2", map[string]string{annHostname: "forbidden"}, tcp(80))
	step(time.Minute)
	if s := mg.takeSubmits(); len(s) != 2 || s[0] != "publish web/shop forbidden" || s[1] != "publish web/shop " {
		t.Errorf("submits %v", s)
	}
	step(time.Minute)
	step(time.Minute)
	if s := mg.takeSubmits(); len(s) != 0 {
		t.Errorf("the refused short name again: %v", s)
	}
	if c := condition(kube.service("web", "shop"), "NameNotPermitted"); c == nil || c.Status != "True" {
		t.Errorf("NameNotPermitted %+v", c)
	}

	// A refusal: the reason of Ready, and no new request until the resync.
	kube.addService("web", "clash", "svc-3", nil, tcp(80))
	step(time.Minute)
	step(time.Minute)
	if s := mg.takeSubmits(); len(s) != 1 {
		t.Errorf("submits of a refused Service %v", s)
	}
	if c := condition(kube.service("web", "clash"), "Ready"); c == nil || c.Reason != "NameConflict" {
		t.Errorf("Ready of a refused Service %+v", c)
	}

	// S-346 (SR-2026-12-15): a Service without a selector (its EndpointSlices can name any address): not published.
	kube.addService("web", "manual", "svc-4", nil, tcp(80))
	kube.mu.Lock()
	kube.services["web/manual"].Spec.Selector = nil
	kube.mu.Unlock()
	step(time.Second)
	if s := mg.takeSubmits(); len(s) != 0 {
		t.Errorf("submits of a Service without a selector: %v", s)
	}
	if c := condition(kube.service("web", "manual"), "Ready"); c == nil || c.Status != "False" || c.Reason != "SelectorRequired" {
		t.Errorf("Ready of a Service without a selector: %+v", c)
	}

	// A new Service with the same name: a new publication.
	kube.addService("tools", "gitlab", "svc-1b", nil, tcp(443))
	step(time.Minute)
	s := mg.takeSubmits()
	if len(s) != 2 || s[0] != "unpublish "+id || s[1] != "publish tools/gitlab " {
		t.Errorf("a new UID: %v", s)
	}
	if kube.object(ns+"/serviceaccounts/"+proxyName(id)) != nil || kube.object(ns+"/configmaps/"+proxyName(id)) != nil {
		t.Error("the proxy of the old publication stays")
	}

	// The Service is gone: unpublish, and the proxy is removed.
	kube.mu.Lock()
	delete(kube.services, "tools/gitlab")
	kube.mu.Unlock()
	// Two reconciles within the minute of the cached state: one unpublish (the second one failed in the VM test).
	step(time.Second)
	step(time.Second)
	step(time.Minute)
	step(time.Minute)
	s = mg.takeSubmits()
	if len(s) != 1 || !strings.HasPrefix(s[0], "unpublish k8p_") {
		t.Errorf("the deletion: %v", s)
	}
	for p := range kube.objects {
		if strings.Contains(p, "serviceaccounts/") && kube.objects[p]["metadata"].(map[string]any)["labels"].(map[string]any)[labelService] == "gitlab" {
			t.Errorf("the proxy of a deleted Service stays: %s", p)
		}
	}
}

// TestReconcileSecret: keys secret gives the proxy a Secret, a Role only for it, and the egress to the API server.
// TestReconcileHostnames (plan 59 §3.3, §3.4, §3.1): the annotation magrathea.io/hostnames gives the extra names with
// their source; a name outside the zone, a refused and a waiting name give conditions; a change of only the names
// waits namesDelay; an applied publication with open names is sent again at the resync; without the zone of the
// network (an old server node) the operator sends the fields of plan 56.
func TestReconcileHostnames(t *testing.T) {
	kube, mg := newFakeKube(), newFakeMagrathea()
	mg.zone = "home.internal"
	srv := httptest.NewServer(kube)
	defer srv.Close()
	cfg := testConfig(t)
	o, err := New(cfg, &k8sapi.Client{Base: srv.URL, HTTP: srv.Client()}, mg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	o.now = func() time.Time { return now }
	o.lookup = func(string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil }
	ctx := context.Background()
	step := func(d time.Duration) {
		t.Helper()
		now = now.Add(d)
		if err := o.Reconcile(ctx); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
	}
	tcp := ServicePort{Protocol: "TCP", Port: 443, TargetPort: json.RawMessage(`"https"`)}
	kube.addService("tools", "wiki", "svc-1", map[string]string{annHostname: "w",
		annHostnames: "Wiki.tools.prod.home.internal., git.home.internal, taken.home.internal, ask.home.internal, " +
			"x.example.com, git.home.internal"}, tcp)

	step(0)
	if s := mg.takeSubmits(); len(s) != 1 || s[0] != "publish tools/wiki  +ask +git +taken +w.prod +wiki.tools.prod" {
		t.Fatalf("submits %v", s)
	}
	for _, p := range mg.pubs {
		for _, n := range p.Publication.GetNames() {
			if n.GetSourceKind() != "service" || n.GetSourceNamespace() != "tools" || n.GetSourceObject() != "wiki" {
				t.Errorf("the source of %s: %v", n.GetName(), n)
			}
		}
	}
	if c := condition(kube.service("tools", "wiki"), "NameOutsideZone"); c == nil || c.Status != "True" ||
		!strings.Contains(c.Message, "x.example.com") || strings.Contains(c.Message, "git") {
		t.Errorf("NameOutsideZone: %+v", c)
	}

	step(time.Minute)
	if s := mg.takeSubmits(); len(s) != 0 {
		t.Errorf("submits after the publication: %v", s)
	}
	svc := kube.service("tools", "wiki")
	if c := condition(svc, "NameNotPermitted"); c == nil || c.Status != "True" ||
		!strings.Contains(c.Message, "1 names") || !strings.Contains(c.Message, "taken.home.internal") {
		t.Errorf("NameNotPermitted: %+v", c)
	}
	if c := condition(svc, "NamePending"); c == nil || c.Status != "True" || !strings.Contains(c.Message, "ask.home.internal") {
		t.Errorf("NamePending: %+v", c)
	}

	// A change of only the names: the request waits namesDelay.
	kube.mu.Lock()
	kube.services["tools/wiki"].Metadata.Annotations[annHostnames] = "git.home.internal, ask.home.internal"
	kube.mu.Unlock()
	step(time.Minute)
	if s := mg.takeSubmits(); len(s) != 0 {
		t.Errorf("a change of the names without the delay: %v", s)
	}
	step(namesDelay)
	if s := mg.takeSubmits(); len(s) != 1 || s[0] != "publish tools/wiki  +ask +git +w.prod" {
		t.Errorf("submits after the delay: %v", s)
	}
	step(time.Minute)
	if c := condition(kube.service("tools", "wiki"), "NameNotPermitted"); c != nil && c.Status == "True" {
		t.Errorf("NameNotPermitted after the change: %+v", c)
	}

	// The name ask waits: at the resync the operator sends the applied request again.
	step(time.Minute)
	if s := mg.takeSubmits(); len(s) != 0 {
		t.Errorf("submits before the resync: %v", s)
	}
	step(cfg.Resync)
	if s := mg.takeSubmits(); len(s) != 1 {
		t.Errorf("submits at the resync: %v", s)
	}

	// Without the zone of the network: the short name of plan 56, no extra names.
	svc = kube.service("tools", "wiki")
	p, outside, _ := svc.publication(mg.cluster, "", "k8p_1", &k8sapi.ObjectMeta{Name: "sa"}, "tools", nil)
	if p.GetShortName() != "w" || len(p.GetNames()) != 0 || outside != nil {
		t.Errorf("the request without the zone: %v, outside %v", p, outside)
	}
}

func TestReconcileSecret(t *testing.T) {
	kube, mg := newFakeKube(), newFakeMagrathea()
	mg.cluster.ProxyKeys = "secret"
	srv := httptest.NewServer(kube)
	defer srv.Close()
	o, err := New(testConfig(t), &k8sapi.Client{Base: srv.URL, HTTP: srv.Client()}, mg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	o.now = func() time.Time { return now }
	o.lookup = func(string) ([]netip.Addr, error) { return nil, fmt.Errorf("no DNS") }
	kube.addService("tools", "gitlab", "svc-1", nil, ServicePort{Port: 443})
	for range 2 {
		if err := o.Reconcile(context.Background()); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
	}
	var id string
	for pid := range mg.pubs {
		id = pid
	}
	name := proxyName(id)
	role := kube.object("/apis/rbac.authorization.k8s.io/v1/namespaces/magrathea-system/roles/" + name)
	if role == nil || kube.object("/api/v1/namespaces/magrathea-system/secrets/"+name) == nil ||
		kube.object("/apis/rbac.authorization.k8s.io/v1/namespaces/magrathea-system/rolebindings/"+name) == nil {
		t.Fatal("no Secret, Role or RoleBinding")
	}
	b, _ := json.Marshal(role)
	if !strings.Contains(string(b), `"resourceNames":["`+name+`"]`) || !strings.Contains(string(b), `"verbs":["get","update"]`) {
		t.Errorf("the Role %s", b)
	}
	cm := kube.object("/api/v1/namespaces/magrathea-system/configmaps/" + name)
	pc, err := k8sproxy.ParseConfig([]byte(cm["data"].(map[string]any)[proxyConfigFile].(string)))
	if err != nil || pc.Keys != "secret" || pc.Secret != name {
		t.Errorf("the configuration %+v %v", pc, err)
	}
	b, _ = json.Marshal(kube.object("/apis/apps/v1/namespaces/magrathea-system/statefulsets/" + name))
	if !strings.Contains(string(b), `"automountServiceAccountToken":true`) {
		t.Error("keys secret: the proxy has no token for the API server")
	}
}

func TestParseConfig(t *testing.T) {
	c := testConfig(t)
	if c.TokenFile != DefaultTokenFile || c.Health != ":8081" || c.Resync != 5*time.Minute || c.Proxy.ImagePullPolicy != "IfNotPresent" {
		t.Errorf("the defaults %+v", c)
	}
	fp := strings.Repeat("ab", 32)
	good := "network:\n  id: net_1\n  fingerprint: " + fp + "\n  endpoints: [https://192.0.2.1:4433]\n  pins: [" + fp + "]\n" +
		"cluster: k8c_1\nproxy:\n  image: x\n"
	for name, bad := range map[string]string{
		"unknown key": good + "other: 1\n",
		"no image":    strings.Replace(good, "  image: x\n", "  image: \"\"\n", 1),
		"cluster":     strings.Replace(good, "k8c_1", "dev_1", 1),
		"network":     strings.Replace(good, "net_1", "x", 1),
		"resync":      good + "resync: 10s\n",
		"pins":        strings.Replace(good, "pins: ["+fp+"]", "pins: []", 1),
		// S-352 (SR-2026-12-15): only https endpoints.
		"http": strings.Replace(good, "https://192.0.2.1:4433", "http://192.0.2.1:4433", 1),
		"host": strings.Replace(good, "https://192.0.2.1:4433", "https://", 1),
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
