package k8soperator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/k8sapi"
	"github.com/scm2342/magrathea/internal/k8stoken"
	"google.golang.org/protobuf/proto"
)

// The timing of the operator (technical defaults, plan 56 §10). The rate limit of a cluster on a node is 120 calls of
// the operator in an hour (§5.2): GetCluster at most once in a minute, the key report once in an hour, and a request
// only for a difference.
const (
	clusterMinInterval = time.Minute
	// namesDelay collects the changes of the names of a publication (plan 59 §3.1).
	namesDelay        = 30 * time.Second
	keyReportInterval = time.Hour
	debounce          = 2 * time.Second
	// identityCheck: while a ConfigMap magrathea-identity exists, the operator asks GetCluster this often for a new
	// manifest (S-521): after a rotation of the node keys, the verifiers need the new chain soon. 30 calls in an hour.
	identityCheck = 2 * time.Minute
)

// Operator is the operator of one cluster.
type Operator struct {
	cfg    *Config
	api    *k8sapi.Client
	mg     Magrathea
	log    *slog.Logger
	now    func() time.Time
	lookup func(string) ([]netip.Addr, error)

	mu      sync.Mutex
	state   *apiv1.K8SServiceGetClusterResponse // the last answer of GetCluster
	stateAt time.Time
	dirty   bool // a request was sent: GetCluster again
	// unpublished has the publications that were removed after the last GetCluster: the cached state still has them.
	unpublished map[string]bool
	keysAt      time.Time // the last key report
	sent        map[string]*sent
	applied     map[string]string // the hash of each applied object (path): apply again only after a change or a resync
	appliedAt   time.Time
	lastOK      time.Time // the last reconcile without an error of Magrathea
	trigger     chan struct{}
	// namesSeen is the time when a change of only the names of a publication was first seen (plan 59 §3.1).
	namesSeen map[string]time.Time
	// The Gateway API (plan 59 §3.4): the routes of one reconcile, the time of each Event, the watches, the context of
	// Run (nil: no watches).
	gw      *gatewayState
	events  map[string]time.Time
	watched map[string]bool
	runCtx  context.Context
	// identityNS has the namespaces with the ConfigMap magrathea-identity of this operator (plan 66 §5).
	identityNS map[string]bool
}

// sent is the last request for a Service, and its result.
type sent struct {
	req   *raftv1.PublishService // the request of the Service
	at    time.Time
	err   error // the result of the request that was sent (without the short name when short is set)
	short error // the refusal NameNotPermitted: the request was sent again without the short name (plan 56 §7.2)
}

// effective is the request that was sent for want.
func (s *sent) effective() *raftv1.PublishService {
	if s.short == nil {
		return s.req
	}
	w := proto.CloneOf(s.req)
	w.ShortName = ""
	return w
}

// New returns an operator; mg nil: the client of the server nodes.
func New(cfg *Config, api *k8sapi.Client, mg Magrathea, log *slog.Logger) (*Operator, error) {
	if mg == nil {
		c, err := newClient(cfg)
		if err != nil {
			return nil, err
		}
		mg = c
	}
	return &Operator{cfg: cfg, api: api, mg: mg, log: log, now: time.Now, lookup: lookupHost, sent: map[string]*sent{},
		applied: map[string]string{}, trigger: make(chan struct{}, 1), namesSeen: map[string]time.Time{},
		events: map[string]time.Time{}, identityNS: map[string]bool{}}, nil
}

// Run reconciles at each change of a Service or a proxy pod, and at least each resync, until ctx ends.
func (o *Operator) Run(ctx context.Context) error {
	health := &http.Server{Addr: o.cfg.Health, Handler: o.healthHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := health.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			o.log.Error("health endpoint", "error", err)
		}
	}()
	defer health.Close()
	o.runCtx = ctx
	for _, path := range o.servicePaths() {
		go o.watch(ctx, path)
	}
	for {
		if err := o.Reconcile(ctx); err != nil {
			o.log.Warn("reconcile", "error", err)
		}
		// Again after a minute while a request waits for its result or a proxy is not ready (dirty).
		wait := o.cfg.Resync
		if o.pendingWork() {
			wait = clusterMinInterval
		} else if o.identityActive() {
			wait = min(wait, identityCheck)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-o.trigger:
		case <-time.After(wait):
		}
		select { // collect the events of some seconds into one reconcile
		case <-ctx.Done():
			return nil
		case <-time.After(debounce):
		}
	}
}

// pendingWork reports whether a reconcile should run again soon.
func (o *Operator) pendingWork() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.dirty
}

// identityActive reports whether the operator wrote a ConfigMap magrathea-identity (S-521: it looks for a new manifest
// each identityCheck).
func (o *Operator) identityActive() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.identityNS) > 0
}

func (o *Operator) kick() {
	select {
	case o.trigger <- struct{}{}:
	default:
	}
}

// servicePaths returns the collections of the Services: all namespaces, or the namespaces of the configuration.
func (o *Operator) servicePaths() []string {
	if len(o.cfg.Namespaces) == 0 {
		return []string{"/api/v1/services"}
	}
	var out []string
	for _, ns := range o.cfg.Namespaces {
		out = append(out, "/api/v1/namespaces/"+ns+"/services")
	}
	return out
}

// watch triggers a reconcile at each change of an object of the collection.
func (o *Operator) watch(ctx context.Context, collection string) {
	for ctx.Err() == nil {
		var list struct {
			Metadata k8sapi.ListMeta `json:"metadata"`
		}
		err := o.api.Get(ctx, collection, &list)
		if err == nil {
			err = o.api.Watch(ctx, collection, list.Metadata.ResourceVersion, 5*time.Minute, func(ev k8sapi.WatchEvent) {
				if ev.Type != "BOOKMARK" {
					o.kick()
				}
			})
		}
		if err != nil && ctx.Err() == nil {
			o.log.Info("the watch of the Services", "collection", collection, "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
		}
	}
}

// cluster returns the state of Magrathea: the last answer, or a new one after a request or after the resync.
func (o *Operator) cluster(ctx context.Context) (*apiv1.K8SServiceGetClusterResponse, error) {
	now := o.now()
	o.mu.Lock()
	st, at, dirty, keysAt := o.state, o.stateAt, o.dirty, o.keysAt
	o.mu.Unlock()
	maxAge := o.cfg.Resync
	if o.identityActive() {
		maxAge = min(maxAge, identityCheck)
	}
	if st != nil && now.Sub(at) < maxAge && (!dirty || now.Sub(at) < clusterMinInterval) {
		return st, nil
	}
	var keyIDs []string
	report := now.Sub(keysAt) >= keyReportInterval
	if report {
		var err error
		if keyIDs, err = o.clusterKeyIDs(ctx); err != nil {
			o.log.Warn("the signing keys of the cluster (the key report)", "error", err)
			report = false
		}
	}
	st, err := o.mg.GetCluster(ctx, keyIDs)
	if err != nil {
		return nil, fmt.Errorf("GetCluster: %w", err)
	}
	if len(st.GetUnpinnedKeyIds()) > 0 {
		o.log.Warn("the cluster has a signing key that is not pinned in Magrathea: put the new JWKS into the cluster object",
			"keys", strings.Join(st.GetUnpinnedKeyIds(), ","))
	}
	o.mu.Lock()
	o.state, o.stateAt, o.dirty = st, now, false
	clear(o.unpublished)
	if report {
		o.keysAt = now
	}
	o.mu.Unlock()
	return st, nil
}

// clusterKeyIDs returns the key IDs of the JWKS of the API server (the ClusterRole
// system:service-account-issuer-discovery).
func (o *Operator) clusterKeyIDs(ctx context.Context) ([]string, error) {
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := o.api.Get(ctx, "/openid/v1/jwks", &jwks); err != nil {
		return nil, err
	}
	var out []string
	for _, k := range jwks.Keys {
		if k.Kid != "" && len(k.Kid) <= 128 && !slices.Contains(out, k.Kid) {
			out = append(out, k.Kid)
		}
	}
	switch {
	case len(out) == 0:
		return nil, errors.New("no key ID")
	case len(out) > k8stoken.MaxKeys: // S-349: the server nodes take at most 16 (Magrathea pins at most 16)
		return nil, fmt.Errorf("the cluster has more than %d signing keys", k8stoken.MaxKeys)
	}
	return out, nil
}

// services returns the Services of the class in the namespaces of the operator.
func (o *Operator) services(ctx context.Context) ([]*Service, error) {
	var out []*Service
	for _, path := range o.servicePaths() {
		var list ServiceList
		if err := o.api.Get(ctx, path, &list); err != nil {
			return nil, err
		}
		for i := range list.Items {
			out = append(out, &list.Items[i])
		}
	}
	return out, nil
}

// proxyAccounts returns the ServiceAccounts of the proxies, by publication ID.
func (o *Operator) proxyAccounts(ctx context.Context, ns string) (map[string]k8sapi.ObjectMeta, error) {
	var list struct {
		Items []struct {
			Metadata k8sapi.ObjectMeta `json:"metadata"`
		} `json:"items"`
	}
	if err := o.api.Get(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts?labelSelector="+
		url.QueryEscape(labelManagedBy+"="+managedBy), &list); err != nil {
		return nil, err
	}
	out := map[string]k8sapi.ObjectMeta{}
	for _, it := range list.Items {
		if id := it.Metadata.Labels[labelPublication]; id != "" {
			out[id] = it.Metadata
		}
	}
	return out, nil
}

// readyPods returns the publications whose proxy pod is ready.
func (o *Operator) readyPods(ctx context.Context, ns string) (map[string]bool, error) {
	var list struct {
		Items []struct {
			Metadata k8sapi.ObjectMeta `json:"metadata"`
			Status   struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := o.api.Get(ctx, "/api/v1/namespaces/"+ns+"/pods?labelSelector="+
		url.QueryEscape(labelApp+"="+appProxy), &list); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, it := range list.Items {
		for _, c := range it.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				out[it.Metadata.Labels[labelPublication]] = true
			}
		}
	}
	return out, nil
}

// status is the result of the reconcile of one Service.
type status struct {
	ready      bool
	reason     string // the reason of Ready (Ready when ready)
	message    string
	warnings   map[string]string // the conditions with the status True: the type and the message
	address    string            // the IPv4 address of the device
	hostname   string            // the first name
	hasAddress bool
	// identity is the condition Identity (plan 66 §4): nil when the publication has the identity off (the condition
	// then says Off only when the Service had it).
	identity *Condition
}

// condRE finds the condition in a refusal of the state machine (plan 56 §6, "A refusal names the condition").
var condRE = regexp.MustCompile(`(?:PublishService|UnpublishService): ([A-Z][A-Za-z]+): `)

// Reconcile compares the Services with the publications and the proxies, and makes them equal.
func (o *Operator) Reconcile(ctx context.Context) error {
	st, err := o.cluster(ctx)
	if err != nil {
		return err
	}
	c := st.GetCluster()
	ns := c.GetProxyNamespace()
	if o.api.Namespace != "" && ns != o.api.Namespace {
		return fmt.Errorf("the proxy namespace %s of the cluster object is not the namespace %s of the operator", ns,
			o.api.Namespace)
	}
	svcs, err := o.services(ctx)
	if err != nil {
		return fmt.Errorf("the Services: %w", err)
	}
	accounts, err := o.proxyAccounts(ctx, ns)
	if err != nil {
		return fmt.Errorf("the ServiceAccounts of the proxies: %w", err)
	}
	ready, err := o.readyPods(ctx, ns)
	if err != nil {
		return fmt.Errorf("the proxy pods: %w", err)
	}
	pubs := map[string]*apiv1.K8SPublication{}
	o.mu.Lock()
	for _, p := range st.GetPublications() {
		if !o.unpublished[p.GetPublication().GetId()] {
			pubs[p.GetPublication().GetNamespace()+"/"+p.GetPublication().GetService()] = p
		}
	}
	o.mu.Unlock()
	pending := map[string]string{}
	for _, p := range st.GetPending() {
		pending[p.GetNamespace()+"/"+p.GetService()] = p.GetReason()
	}
	byService := map[string]k8sapi.ObjectMeta{}
	for _, sa := range accounts {
		byService[sa.Labels[labelNamespace]+"/"+sa.Labels[labelService]] = sa
	}
	o.gw = nil // the routes are read again in each reconcile
	resync := o.now().Sub(o.appliedAt) >= o.cfg.Resync
	if resync {
		o.appliedAt = o.now()
		clear(o.applied)
	}

	var errs []error
	keep := map[string]bool{} // the publication IDs that stay
	identity := identityEntries{}
	gone := map[string]bool{} // the publications that were removed in this reconcile
	for _, svc := range svcs {
		if !svc.ours() {
			continue
		}
		key := svc.key()
		pub := pubs[key]
		if pub != nil && pub.GetPublication().GetServiceUid() != svc.Metadata.UID {
			// A new Service with the same name: a new publication (plan 56 §6).
			if err := o.unpublish(ctx, pub.GetPublication().GetId()); err != nil {
				errs = append(errs, err)
				continue
			}
			gone[pub.GetPublication().GetId()] = true
			pub = nil
		}
		id := ""
		sa, hasSA := byService[key]
		if hasSA && sa.Annotations[annServiceUID] != svc.Metadata.UID {
			hasSA = false // the proxy of an older Service with this name
		}
		if pub != nil {
			id = pub.GetPublication().GetId()
		} else if hasSA {
			id = sa.Labels[labelPublication] // a request that waits, or an operator that restarted
		}
		var existing *k8sapi.ObjectMeta
		if hasSA && sa.Labels[labelPublication] == id && sa.UID != "" {
			existing = &sa
		}
		if id == "" {
			if id, err = ids.New(ids.Publication, o.now()); err != nil {
				return err
			}
		}
		keep[id] = true
		s := o.service(ctx, c, st.GetZone(), svc, id, existing, pub, pending[key], ready[id])
		identity.add(svc, pub)
		if !s.ready {
			o.mu.Lock()
			o.dirty = true // look again in a minute: a proxy enrolls, an admin approves
			o.mu.Unlock()
		}
		if err := o.writeStatus(ctx, svc, s); err != nil {
			errs = append(errs, fmt.Errorf("the status of %s: %w", key, err))
		}
	}
	errs = append(errs, o.writeIdentityMaps(ctx, st, identity)...)
	// The publications without a Service of the class, and the proxies without a publication.
	for key, pub := range pubs {
		id := pub.GetPublication().GetId()
		if keep[id] || gone[id] {
			continue
		}
		o.log.Info("the Service is gone: unpublish", "service", key, "publication", id)
		if err := o.unpublish(ctx, id); err != nil {
			errs = append(errs, err)
		}
	}
	for id, sa := range accounts {
		if keep[id] {
			continue
		}
		o.log.Info("remove the proxy", "publication", id, "service", sa.Labels[labelNamespace]+"/"+sa.Labels[labelService])
		if err := o.api.Delete(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts/"+sa.Name); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		o.mu.Lock()
		o.lastOK = o.now()
		o.mu.Unlock()
	}
	return errors.Join(errs...)
}

// annServiceUID is the annotation of the ServiceAccount of a proxy with the UID of its Service.
const annServiceUID = "magrathea.io/service-uid"

func (o *Operator) unpublish(ctx context.Context, id string) error {
	if err := o.mg.Unpublish(ctx, id); err != nil {
		return fmt.Errorf("UnpublishService %s: %w", id, err)
	}
	o.mu.Lock()
	o.dirty = true
	if o.unpublished == nil {
		o.unpublished = map[string]bool{}
	}
	o.unpublished[id] = true
	o.mu.Unlock()
	return nil
}

// service makes the publication and the proxy of one Service equal to the Service, and returns its status.
func (o *Operator) service(ctx context.Context, c *raftv1.PutK8SCluster, zone string, svc *Service, id string,
	sa *k8sapi.ObjectMeta, pub *apiv1.K8SPublication, pendingReason string, podReady bool) *status {
	s := &status{warnings: map[string]string{}}
	key := svc.key()
	// S-346: only a Service with a selector. The EndpointSlices of a Service without one can name any address (also
	// outside the namespace of the Service), and the egress of the proxy would permit it.
	if len(svc.Spec.Selector) == 0 {
		s.reason, s.message = "SelectorRequired", "the Service has no selector: Magrathea publishes only a Service "+
			"with a selector"
		if pub != nil {
			if err := o.unpublish(ctx, id); err != nil {
				s.message += "; " + err.Error()
			}
		}
		return s
	}
	if _, other := svc.ports(); len(other) > 0 {
		s.warnings["ProtocolNotSupported"] = "only TCP: the ports " + strings.Join(other, ", ") + " are not published"
	}
	for _, p := range svc.Spec.Ports {
		if p.protocol() == "udp" {
			s.warnings["ProtocolNotSupported"] = "only TCP: the proxy does not forward the UDP ports"
		}
	}
	proxyProtocolWarnings(svc, s.warnings)
	if svc.nodePorts() {
		s.warnings["NodePorts"] = "the Service has node ports: it is also reachable on each node of the cluster, " +
			"without the policy of Magrathea; set spec.allocateLoadBalancerNodePorts: false"
	}
	// The Gateway of the Service (plan 59 §3.2): a Service of a controller namespace has the scope of the namespace of
	// its Gateway, and without the labels it is not published.
	link, required := o.gatewayOf(c, svc)
	src := svc.Metadata.Namespace
	if required {
		if link == nil {
			s.reason, s.message = "GatewayRequired", "the Service is in a controller namespace and has not the labels "+
				o.cfg.Gateway.NameLabel+" and "+o.cfg.Gateway.NamespaceLabel+" of its Gateway"
			if pub != nil {
				if err := o.unpublish(ctx, id); err != nil {
					s.message += "; " + err.Error()
				}
			}
			return s
		}
		src = link.namespace
	}
	var routes *routeResult
	if link != nil && o.cfg.Gateway.API && c.GetGatewayApi() == "on" {
		var err error
		if routes, err = o.routeNames(ctx, link, zone); err != nil {
			// Without the routes the request would remove their names: wait for the next reconcile.
			s.reason, s.message = "Pending", err.Error()
			o.mu.Lock()
			o.dirty = true
			o.mu.Unlock()
			return s
		}
	} else {
		routes = &routeResult{}
	}
	// The ServiceAccount of the proxy (the publication needs its UID).
	if sa == nil {
		var err error
		if sa, err = o.serviceAccount(ctx, c.GetProxyNamespace(), id, svc); err != nil {
			s.reason, s.message = "Pending", "the ServiceAccount of the proxy: "+err.Error()
			return s
		}
	}
	want, outside, dup := svc.publication(c, zone, id, sa, src, routes.names)
	outside = append(outside, routes.outside...)
	events := routes.events
	for _, d := range dup {
		reason := "LimitReached"
		if slices.ContainsFunc(want.GetNames(), func(n *raftv1.K8SExtraName) bool { return n.GetName() == d.GetName() }) {
			reason = "NameNotPermitted"
		}
		if r := routes.byKey[d.GetSourceNamespace()+"/"+d.GetSourceObject()]; r != nil {
			events = append(events, routeEvent{route: r, reason: reason, names: []string{d.GetName() + "." + zone}})
		}
	}
	if len(outside) > 0 {
		s.warnings["NameOutsideZone"] = fmt.Sprintf("%d names are not in the zone %s and are not published: %s",
			len(outside), zone, strings.Join(outside, ", "))
	}
	o.mu.Lock()
	last := o.sent[key]
	o.mu.Unlock()
	if last != nil && !proto.Equal(last.req, want) {
		last = nil // the Service changed
	}
	effective := want
	if last != nil {
		effective = last.effective()
	}
	applied := pub != nil && proto.Equal(pub.GetPublication(), effective)
	switch {
	case applied && openNames(pub) && (last == nil || o.now().Sub(last.at) >= o.cfg.Resync):
		// Plan 59 §3.7: the scope of the cluster object can now permit a name that waits or was refused.
		last = o.publish(ctx, key, want)
	case applied:
		o.namesAt(key, false)
	case pub != nil && namesOnly(pub.GetPublication(), want) && !o.namesAt(key, true):
		// Plan 59 §3.1: a change of only the names waits 30 seconds, so that one request has the changes of them.
		o.mu.Lock()
		o.dirty = true
		o.mu.Unlock()
	case last != nil && pendingReason != "" && last.err == nil:
		// The request waits for an approval: send it again only after a change.
	case last != nil && o.now().Sub(last.at) < o.cfg.Resync:
		// The same request was refused, or it waits for its result: again at the resync.
	default:
		last = o.publish(ctx, key, want)
		applied = pub != nil && proto.Equal(pub.GetPublication(), last.effective())
	}
	if last != nil && last.short != nil {
		s.warnings["NameNotPermitted"] = last.short.Error()
	}
	if last != nil && last.err != nil && !applied {
		s.reason, s.message = reasonOf(last.err), last.err.Error()
	}
	if pendingReason == "NamePending" && want.GetZoneName() != "" {
		s.warnings["NamePending"] = "the name " + want.GetZoneName() + " directly in the zone waits for the approval of an admin"
	}
	if pub != nil {
		nameWarnings(pub, zone, s.warnings)
		if applied {
			results := map[string]*apiv1.K8SNameResult{}
			for _, r := range pub.GetNameResults() {
				results[r.GetName().GetName()] = r
			}
			events = append(events, resultEvents(want.GetNames(), func(n *raftv1.K8SExtraName) (string, string) {
				r := results[n.GetName()]
				return r.GetResult(), r.GetReason()
			}, routes.byKey, zone)...)
		}
	}
	if err := o.writeEvents(ctx, events); err != nil {
		o.log.Warn("the Events of the routes", "service", key, "error", err)
	}
	if pub == nil {
		if s.reason == "" {
			s.reason = "Pending"
			if pendingReason == "Pending" {
				s.message = "the publication waits for the approval of an admin"
			} else {
				s.message = "the publication is not applied yet"
			}
		}
		return s
	}
	// The proxy.
	p := &proxy{cfg: o.cfg, cluster: c, svc: svc, pub: pub, sa: sa}
	if err := o.applyProxy(ctx, p); err != nil {
		if s.reason == "" {
			s.reason, s.message = "Pending", "the proxy: "+err.Error()
		}
		return s
	}
	s.hostname = statusHostname(pub.GetNames())
	s.address, s.hasAddress = pub.GetAddress4(), pub.GetDeviceId() != ""
	s.identity = identityCondition(pub, svc, s.warnings)
	switch {
	case s.reason != "":
	case pub.GetDeviceId() == "":
		s.reason, s.message = "ProxyNotReady", "the proxy has not enrolled yet"
	case !podReady:
		s.reason, s.message = "ProxyNotReady", "the proxy pod is not ready"
	default:
		s.ready, s.reason, s.message = true, "Ready", "the Service is in the overlay"
	}
	return s
}

// namesAt reports whether a change of only the names of the Service was seen namesDelay before; seen false forgets it.
func (o *Operator) namesAt(key string, seen bool) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !seen {
		delete(o.namesSeen, key)
		return false
	}
	at, ok := o.namesSeen[key]
	if !ok {
		o.namesSeen[key] = o.now()
		return false
	}
	return o.now().Sub(at) >= namesDelay
}

// namesOnly reports whether two requests differ only in their extra names.
func namesOnly(a, b *raftv1.PublishService) bool {
	if proto.Equal(a, b) {
		return false
	}
	x, y := proto.CloneOf(a), proto.CloneOf(b)
	x.Names, y.Names = nil, nil
	return proto.Equal(x, y)
}

// openNames reports whether an extra name of the publication waits or was refused.
func openNames(pub *apiv1.K8SPublication) bool {
	return slices.ContainsFunc(pub.GetNameResults(), func(r *apiv1.K8SNameResult) bool { return r.GetResult() != "applied" })
}

// nameWarnings adds the conditions of the extra names that are not applied (plan 59 §3.4): one neutral reason for a
// name that is not permitted or not free (S-351), with the number of the names.
func nameWarnings(pub *apiv1.K8SPublication, zone string, w map[string]string) {
	by := map[string][]string{}
	for _, r := range pub.GetNameResults() {
		reason := r.GetReason()
		switch reason {
		case "", "NamePending", "LimitReached":
		default: // NameNotPermitted, NameConflict, NameTooLong
			reason = "NameNotPermitted"
		}
		if r.GetResult() != "applied" {
			name := r.GetName().GetName()
			if zone != "" {
				name += "." + zone
			}
			by[reason] = append(by[reason], name)
		}
	}
	for reason, text := range map[string]string{"NamePending": "wait for the approval of an admin",
		"NameNotPermitted": "are not in the scope of the namespace, or are not free",
		"LimitReached":     "are over the limit of the names"} {
		if l := by[reason]; len(l) > 0 {
			w[reason] = fmt.Sprintf("%d names %s: %s", len(l), text, strings.Join(l, ", "))
		}
	}
}

// publish sends a PublishService and keeps the result. A refused short name: again without it (plan 56 §7.2).
func (o *Operator) publish(ctx context.Context, key string, want *raftv1.PublishService) *sent {
	r := &sent{req: want, at: o.now(), err: o.mg.Publish(ctx, want)}
	if r.err != nil && want.GetShortName() != "" && reasonOf(r.err) == "NameNotPermitted" {
		r.short = r.err
		r.err = o.mg.Publish(ctx, r.effective())
	}
	o.mu.Lock()
	o.sent[key] = r
	if r.err == nil {
		o.dirty = true
	}
	o.mu.Unlock()
	if r.err != nil {
		o.log.Info("PublishService refused", "service", key, "error", r.err)
	} else {
		o.log.Info("PublishService", "service", key, "publication", want.GetId(), "without_short_name", r.short != nil)
	}
	return r
}

// reasonOf returns the reason of the condition Ready for a refused request.
func reasonOf(err error) string {
	if m := condRE.FindStringSubmatch(err.Error()); m != nil {
		return m[1]
	}
	switch connect.CodeOf(err) {
	case connect.CodeFailedPrecondition, connect.CodeInvalidArgument, connect.CodePermissionDenied:
		return "Refused"
	}
	return "Pending"
}

// serviceAccount applies the ServiceAccount of the proxy of a publication and returns its metadata (with the UID).
func (o *Operator) serviceAccount(ctx context.Context, ns, id string, svc *Service) (*k8sapi.ObjectMeta, error) {
	name := proxyName(id)
	var out struct {
		Metadata k8sapi.ObjectMeta `json:"metadata"`
	}
	err := o.api.Apply(ctx, "/api/v1/namespaces/"+ns+"/serviceaccounts/"+name, map[string]any{
		"apiVersion": "v1", "kind": "ServiceAccount",
		"metadata": map[string]any{"name": name, "namespace": ns,
			"labels": map[string]any{labelApp: appProxy, labelManagedBy: managedBy, labelPublication: id,
				labelNamespace: svc.Metadata.Namespace, labelService: svc.Metadata.Name},
			"annotations": map[string]any{annServiceUID: svc.Metadata.UID}},
		"automountServiceAccountToken": false}, &out)
	if err != nil {
		return nil, err
	}
	return &out.Metadata, nil
}

// applyProxy applies the objects of a proxy that changed (all at the resync).
func (o *Operator) applyProxy(ctx context.Context, p *proxy) error {
	var err error
	if p.backend, err = o.backends(ctx, p.svc); err != nil {
		return err
	}
	var api []EndpointSlice
	if p.secret() {
		if api, err = o.endpointSlices(ctx, "default", "kubernetes"); err != nil {
			return err
		}
	}
	p.servers = serverRules(o.cfg.Network.Endpoints, o.lookup, api)
	objs, err := p.objects()
	if err != nil {
		return err
	}
	if p.secret() {
		// The Secret is made one time and empty: the proxy writes its keys (plan 56 §9.3).
		sec := map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": p.meta(), "type": "Opaque"}
		if err := o.api.Create(ctx, "/api/v1/namespaces/"+p.cluster.GetProxyNamespace()+"/secrets", sec, nil); err != nil &&
			!k8sapi.IsConflict(err) {
			return fmt.Errorf("the Secret: %w", err)
		}
	}
	for _, obj := range objs {
		if err := o.applyOnce(ctx, obj.path, obj.body); err != nil {
			return fmt.Errorf("%s: %w", obj.path, err)
		}
	}
	return nil
}

// backends returns the egress peers of the backends of a Service: the pods of its selector (S-346: a Service
// without a selector is not published).
func (o *Operator) backends(_ context.Context, svc *Service) ([]any, error) {
	if len(svc.Spec.Selector) == 0 {
		return nil, errors.New("the Service has no selector")
	}
	return backendPeers(svc), nil
}

func (o *Operator) endpointSlices(ctx context.Context, ns, svc string) ([]EndpointSlice, error) {
	var list EndpointSliceList
	err := o.api.Get(ctx, "/apis/discovery.k8s.io/v1/namespaces/"+ns+"/endpointslices?labelSelector="+
		url.QueryEscape("kubernetes.io/service-name="+svc), &list)
	return list.Items, err
}

// writeStatus writes the conditions and the address into the status of the Service, when they are not equal to its
// status now.
func (o *Operator) writeStatus(ctx context.Context, svc *Service, s *status) error {
	now := o.now().UTC().Format(time.RFC3339)
	old := map[string]Condition{}
	for _, c := range svc.Status.Conditions {
		old[c.Type] = c
	}
	var conds []Condition
	changed := false
	add := func(typ, st, reason, msg string) {
		c := Condition{Type: typ, Status: st, ObservedGeneration: svc.Metadata.Generation, LastTransitionTime: now,
			Reason: reason, Message: msg}
		p, ok := old[typ]
		if ok && p.Status == st {
			c.LastTransitionTime = p.LastTransitionTime
		}
		if !ok || p.Status != st || p.Reason != reason || p.Message != msg || p.ObservedGeneration != c.ObservedGeneration {
			changed = true
		}
		conds = append(conds, c)
	}
	if s.reason == "" {
		s.reason = "Pending"
	}
	readyStatus := "False"
	if s.ready {
		readyStatus = "True"
	}
	add("Ready", readyStatus, s.reason, s.message)
	if c := s.identity; c != nil {
		add("Identity", c.Status, c.Reason, c.Message)
	} else if _, had := old["Identity"]; had {
		add("Identity", "False", "Off", "the namespace entry of the cluster object does not permit the identity of the "+
			"caller for this Service")
	}
	for _, typ := range warningTypes {
		if msg, ok := s.warnings[typ]; ok {
			add(typ, "True", typ, msg)
		} else if _, had := old[typ]; had {
			add(typ, "False", "Resolved", "")
		}
	}
	var ingress []Ingress
	if s.hasAddress && s.address != "" {
		ingress = []Ingress{{IP: s.address, IPMode: "Proxy", Hostname: s.hostname}}
	}
	if !changed && slices.Equal(ingress, svc.Status.LoadBalancer.Ingress) &&
		len(conds) == len(svc.Status.Conditions) {
		return nil
	}
	if ingress == nil {
		ingress = []Ingress{}
	}
	return o.api.Apply(ctx, "/api/v1/namespaces/"+svc.Metadata.Namespace+"/services/"+svc.Metadata.Name+"/status",
		map[string]any{"apiVersion": "v1", "kind": "Service",
			"metadata": map[string]any{"name": svc.Metadata.Name, "namespace": svc.Metadata.Namespace},
			"status":   map[string]any{"conditions": conds, "loadBalancer": map[string]any{"ingress": ingress}}}, nil)
}

// warningTypes are the conditions of a Service besides Ready (plan 56 §9.5).
var warningTypes = []string{"NamePending", "NameNotPermitted", "NameOutsideZone", "LimitReached", "NodePorts",
	"ProtocolNotSupported", "ProxyProtocolNodePorts", "IdentityWaitsForProxyProtocol"}

// identityWaits are the reason and the message of the condition Identity for each reason of the state waits (plan 66
// §4).
var identityWaits = map[string][2]string{
	"gate":       {"WaitsForGate", "not all server nodes have the feature k8s/identity: update the server nodes"},
	"capability": {"WaitsForCapability", "the proxy does not report device/service-identity-signed: update the image of the proxy"},
	"limit":      {"WaitsForLimit", "the Service has more callers than the limit of the table: the proxy gets no table"},
	"annotation": {"WaitsForProxyProtocol", "set the annotation magrathea.io/proxy-protocol: v2 on the Service"},
}

// identityCondition returns the condition Identity of a publication (nil: off, or a server node of an older release),
// and adds the warning IdentityWaitsForProxyProtocol when the identity is permitted and the Service has not the
// annotation magrathea.io/proxy-protocol: v2 (plan 66 §4).
func identityCondition(pub *apiv1.K8SPublication, svc *Service, w map[string]string) *Condition {
	var c *Condition
	switch pub.GetIdentity() {
	case "", "off":
		return nil
	case "active":
		c = &Condition{Status: "True", Reason: "Active", Message: "the backend gets the signed identity of each caller " +
			"in the PROXY header (the TLVs 0xE0 and 0xE1)"}
	default:
		r, ok := identityWaits[pub.GetIdentityWaits()]
		if !ok {
			r = [2]string{"Waits", "the identity of the caller waits: " + pub.GetIdentityWaits()}
		}
		c = &Condition{Status: "False", Reason: r[0], Message: r[1]}
	}
	if pub.GetIdentityWaits() == "annotation" || svc.proxyProtocol() != "v2" {
		w["IdentityWaitsForProxyProtocol"] = "the namespace entry permits the identity of the caller: set the " +
			"annotation magrathea.io/proxy-protocol: v2 on the Service (the backend must verify the TLV 0xE1)"
	}
	return c
}

// healthHandler answers /healthz (the process runs) and /readyz (a reconcile without an error in the last 15 minutes).
func (o *Operator) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		o.mu.Lock()
		ok := !o.lastOK.IsZero() && o.now().Sub(o.lastOK) < 15*time.Minute
		o.mu.Unlock()
		if !ok {
			http.Error(w, "no reconcile without an error in the last 15 minutes", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

// statusHostname is the hostname of the status of a Service: the first name without a wildcard (the API server
// refuses a wildcard in status.loadBalancer.ingress).
func statusHostname(names []string) string {
	for _, n := range names {
		if !strings.Contains(n, "*") {
			return n
		}
	}
	return ""
}
