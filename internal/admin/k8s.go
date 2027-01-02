package admin

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

// K8sClusters returns the Kubernetes clusters with their publications and the values of the Helm chart (release
// 0.47, plan 56 §4).
func (c *Client) K8sClusters(ctx context.Context) (*apiv1.ListK8SClustersResponse, error) {
	var resp *connect.Response[apiv1.ListK8SClustersResponse]
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		var err error
		resp, err = s.ListK8SClusters(ctx, connect.NewRequest(&apiv1.ListK8SClustersRequest{}))
		return err
	}); err != nil {
		return nil, err
	}
	if err := c.k8sNetwork(ctx, resp.Msg); err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// k8sNetwork replaces the network part of the values of the chart with the identity of the agent of this device
// (S-344): the agent checked the manifest chain of the fingerprint, the answering node did not prove it. The node must
// name the same network and fingerprint. Without the agent socket (the web GUI in the Android app): no network values.
func (c *Client) k8sNetwork(ctx context.Context, l *apiv1.ListK8SClustersResponse) error {
	lc, ok := c.dev.(interface {
		Local() localv1connect.LocalAgentServiceClient
	})
	if !ok {
		l.Fingerprint, l.Endpoints, l.Pins = nil, nil, nil
		return nil
	}
	r, err := lc.Local().GetIdentity(ctx, connect.NewRequest(&localv1.GetIdentityRequest{}))
	if err != nil {
		return err
	}
	id := r.Msg
	if len(id.GetNetworkFingerprint()) != 32 || !bytes.Equal(id.GetNetworkFingerprint(), l.GetFingerprint()) ||
		id.GetNetworkId() != l.GetNetworkId() {
		return fmt.Errorf("admin: the server node answers for another network (%s) than the agent of this device (%s)",
			l.GetNetworkId(), id.GetNetworkId())
	}
	l.Endpoints, l.Pins = nil, nil
	for _, t := range id.GetTargets() {
		if !t.GetOverlay() && !slices.Contains(l.Endpoints, t.GetBase()) {
			l.Endpoints = append(l.Endpoints, t.GetBase())
		}
		for _, p := range t.GetPins() {
			if !slices.ContainsFunc(l.Pins, func(x []byte) bool { return bytes.Equal(x, p) }) {
				l.Pins = append(l.Pins, p)
			}
		}
	}
	return nil
}

// K8sCluster finds a cluster by its name (nil: none).
func (c *Client) K8sCluster(ctx context.Context, name string) (*apiv1.K8SClusterInfo, *apiv1.ListK8SClustersResponse, error) {
	l, err := c.K8sClusters(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, k := range l.GetClusters() {
		if k.GetCluster().GetName() == name {
			return k, l, nil
		}
	}
	return nil, l, nil
}

// K8sStale: a publication is stale when none of its devices was connected for this time (plan 56 §6).
const K8sStale = 24 * time.Hour

// K8sPublicationStale reports whether a publication is stale at now.
func K8sPublicationStale(p *apiv1.K8SPublication, now time.Time) bool {
	// A new proxy has no presence before the next report of a server node: never seen is not stale.
	return p.GetDeviceId() != "" && p.GetLastSeenMs() != 0 && now.Sub(time.UnixMilli(p.GetLastSeenMs())) > K8sStale
}

// K8sNamespaceSpec is the entry of a namespace in the scope of a cluster, with the names of its groups.
type K8sNamespaceSpec struct {
	Namespace  string
	Groups     []string // names
	ShortNames []string
	Kind       string   // services (empty), routes or controller
	ZoneNames  []string // the names directly in the zone for this namespace
	Wildcards  []string // the parents of the wildcard names below the cluster label
	Identity   []string // the Services (names or patterns) whose backends get the identity of the caller (plan 66)
	// IdentityStrict are the Services with identity: strict (plan 77 §4.6): nil keeps the value of the entry of the
	// same namespace in the state (only with Identity); an empty list: none.
	IdentityStrict []string
}

// K8sNamespaceSyntax is the syntax of a namespace entry of a cluster object.
const K8sNamespaceSyntax = "<namespace>[:<group>,…[:<short name>,…]][:kind=services|routes|controller]" +
	"[:zone-names=<name>,…][:wildcards=<parent>,…][:identity=<service>,…][:identity-strict=<service>,…]"

// ParseK8sNamespace parses <namespace>[:<group>,…[:<short name>,…]] with the options kind=<kind>, zone-names=<name>,…,
// wildcards=<parent>,…, identity=<service>,… and identity-strict=<service>,… at the end (for example tools:db,web:gitlab*, or
// gw::*.apps:kind=routes:zone-names=shop).
func ParseK8sNamespace(s string) (K8sNamespaceSpec, error) {
	all := strings.Split(s, ":")
	var parts []string
	n := K8sNamespaceSpec{}
	for i, p := range all {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			if len(parts) < i {
				return K8sNamespaceSpec{}, fmt.Errorf("%q: the options (kind=, zone-names=, wildcards=, identity=, identity-strict=) are at the end: %s",
					s, K8sNamespaceSyntax)
			}
			parts = append(parts, p)
			continue
		}
		switch k {
		case "kind":
			if n.Kind != "" || v == "" {
				return K8sNamespaceSpec{}, fmt.Errorf("%q: one kind: services, routes or controller", s)
			}
			n.Kind = v
		case "zone-names", "wildcards", "identity", "identity-strict":
			dst := &n.ZoneNames
			switch k {
			case "wildcards":
				dst = &n.Wildcards
			case "identity":
				dst = &n.Identity
			case "identity-strict":
				dst = &n.IdentityStrict
			}
			if *dst != nil {
				return K8sNamespaceSpec{}, fmt.Errorf("%q: %s twice", s, k)
			}
			*dst = []string{}
			for x := range strings.SplitSeq(v, ",") {
				if x = strings.TrimSpace(x); x != "" {
					*dst = append(*dst, x)
				}
			}
		default:
			return K8sNamespaceSpec{}, fmt.Errorf("%q: the option %s is not known: %s", s, k, K8sNamespaceSyntax)
		}
	}
	if len(parts) > 3 || len(parts) == 0 || parts[0] == "" {
		return K8sNamespaceSpec{}, fmt.Errorf("%q: %s", s, K8sNamespaceSyntax)
	}
	split := func(v string) []string {
		var out []string
		for x := range strings.SplitSeq(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	n.Namespace = parts[0]
	if n.Kind == "services" {
		n.Kind = ""
	}
	if len(n.ZoneNames) == 0 {
		n.ZoneNames = nil
	}
	if len(n.Wildcards) == 0 {
		n.Wildcards = nil
	}
	if len(n.Identity) == 0 {
		n.Identity = nil
	}
	if len(parts) > 1 {
		n.Groups = split(parts[1])
	}
	if len(parts) > 2 {
		n.ShortNames = split(parts[2])
	}
	return n, nil
}

// K8sNamespaces returns the namespaces of a cluster object with the IDs of the groups.
func (c *Client) K8sNamespaces(ctx context.Context, specs []K8sNamespaceSpec) ([]*raftv1.K8SNamespace, error) {
	var out []*raftv1.K8SNamespace
	for _, s := range specs {
		// The state wants each list sorted and without a duplicate.
		n := &raftv1.K8SNamespace{Namespace: s.Namespace, ShortNames: sortedSet(s.ShortNames), Kind: s.Kind,
			ZoneNames: sortedSet(s.ZoneNames), Wildcards: sortedSet(s.Wildcards), Identity: sortedSet(s.Identity),
			IdentityStrict: sortedSet(s.IdentityStrict)}
		for _, g := range s.Groups {
			id, err := c.GroupID(ctx, g)
			if err != nil {
				return nil, err
			}
			n.GroupIds = append(n.GroupIds, id)
		}
		n.GroupIds = sortedSet(n.GroupIds)
		out = append(out, n)
	}
	return out, nil
}

// K8sExtraNames returns the number of the applied extra names of all publications of a cluster (the limit max_names).
func K8sExtraNames(k *apiv1.K8SClusterInfo) int {
	n := 0
	for _, p := range k.GetPublications() {
		for _, r := range p.GetNameResults() {
			if r.GetResult() == "applied" {
				n++
			}
		}
	}
	return n
}

// K8sNameSource is the source of an extra name: <kind> <namespace>/<object> (text of a cluster: cleaned, S-353).
func K8sNameSource(n *raftv1.K8SExtraName) string {
	return textsafe.Clean(n.GetSourceKind() + " " + n.GetSourceNamespace() + "/" + n.GetSourceObject())
}

// K8sNameResultText is an extra name of a publication with its source and its result, for example
// "wiki.prod (service tools/wiki): refused, NameNotPermitted".
func K8sNameResultText(r *apiv1.K8SNameResult) string {
	t := textsafe.Clean(r.GetName().GetName()) + " (" + K8sNameSource(r.GetName()) + "): " + r.GetResult()
	if r.GetReason() != "" {
		t += ", " + r.GetReason()
	}
	if n := r.GetWithoutWildcard(); n > 0 {
		t += fmt.Sprintf(" (%d devices of the network have an older agent: they do not get the wildcard)", n)
	}
	return t
}

// sortedSet returns the list sorted and without a duplicate (nil for an empty list).
func sortedSet(l []string) []string {
	if len(l) == 0 {
		return nil
	}
	return slices.Compact(slices.Sorted(slices.Values(l)))
}

// NewK8sClusterID returns the ID of a new cluster object.
func NewK8sClusterID() (string, error) { return ids.New(ids.K8sCluster, time.Now()) }

// K8sClusterSpec is the input of admin k8s cluster put (the CLI, the web GUI and MCP). An empty value keeps the value of
// an existing cluster; a new cluster needs Issuer, JWKS and Profile.
type K8sClusterSpec struct {
	Name, Issuer, Audience, Operator, ProxyNamespace, Profile, NameTemplate, Publish, ProxyKeys string
	JWKS                                                                                        []byte
	MaxServices                                                                                 uint32
	// Namespaces (K8sNamespaceSyntax) and ZoneNames replace the lists when their Set is true.
	Namespaces, ZoneNames       []string
	SetNamespaces, SetZoneNames bool
	// The fields of the Kubernetes names: GatewayAPI on or off, MaxNames (0: no change), FreeLabels (replaced when
	// SetFreeLabels is true or the list is not empty).
	GatewayAPI    string
	MaxNames      uint32
	FreeLabels    []string
	SetFreeLabels bool
}

// K8sNamespaceText is a namespace entry in the syntax of ParseK8sNamespace, with the names of the groups.
func K8sNamespaceText(n *raftv1.K8SNamespace, groups map[string]string) string {
	var gs []string
	for _, id := range n.GetGroupIds() {
		gs = append(gs, cmp.Or(groups[id], id))
	}
	e := n.GetNamespace()
	if len(gs) > 0 || len(n.GetShortNames()) > 0 {
		e += ":" + strings.Join(gs, ",")
	}
	if len(n.GetShortNames()) > 0 {
		e += ":" + strings.Join(n.GetShortNames(), ",")
	}
	if k := n.GetKind(); k != "" && k != "services" {
		e += ":kind=" + k
	}
	if len(n.GetZoneNames()) > 0 {
		e += ":zone-names=" + strings.Join(n.GetZoneNames(), ",")
	}
	if len(n.GetWildcards()) > 0 {
		e += ":wildcards=" + strings.Join(n.GetWildcards(), ",")
	}
	if len(n.GetIdentity()) > 0 {
		e += ":identity=" + strings.Join(n.GetIdentity(), ",")
	}
	if len(n.GetIdentityStrict()) > 0 {
		e += ":identity-strict=" + strings.Join(n.GetIdentityStrict(), ",")
	}
	return e
}

// K8sIdentityText is the effective identity of the caller of a publication for the lists (plan 66 §4).
func K8sIdentityText(state, waits string) string {
	return IdentityText(IdentityKindK8s, IdentityStatus{State: state, Waits: waits})
}

// The kinds of IdentityText: they name the gate and the capability of a reason.
const (
	IdentityKindK8s      = "k8s"
	IdentityKindService  = "service"
	IdentityKindWorkload = "workload"
)

// IdentityStatus is the effective identity of the caller of a service, a publication or a workload class: the state
// (off, active or waits), the reason of waits, the mode (certificate, table or strict; plan 77 §4.3), the reason of
// the mode table and the end of the warm-up.
type IdentityStatus struct {
	State, Waits, Mode, ModeReason string
	CertFromMs                     int64
}

// ServiceIdentityStatus is the status of an identity of a service on its host.
func ServiceIdentityStatus(i *apiv1.ServiceIdentityInfo) IdentityStatus {
	return IdentityStatus{State: i.GetIdentityState(), Waits: i.GetIdentityWaits(), Mode: i.GetIdentityMode(),
		ModeReason: i.GetIdentityModeReason(), CertFromMs: i.GetIdentityCertFromMs()}
}

// WorkloadIdentityStatus is the status of the instances of a workload class.
func WorkloadIdentityStatus(w *apiv1.WorkloadClassInfo) IdentityStatus {
	return IdentityStatus{State: w.GetIdentityState(), Waits: w.GetIdentityWaits(), Mode: w.GetIdentityMode(),
		ModeReason: w.GetIdentityModeReason(), CertFromMs: w.GetIdentityCertFromMs()}
}

// K8sIdentityStatus is the status of a Kubernetes publication.
func K8sIdentityStatus(p *apiv1.K8SPublication) IdentityStatus {
	return IdentityStatus{State: p.GetIdentity(), Waits: p.GetIdentityWaits(), Mode: p.GetIdentityMode(),
		ModeReason: p.GetIdentityModeReason(), CertFromMs: p.GetIdentityCertFromMs()}
}

// IdentityText is the effective identity of the caller for the lists, with the same words for each kind (plan 74 step
// f): off, "on (active)" or "on (waits: <reason>)"; empty without a state (a node of an older release). Plan 77 step f:
// with a mode, "; mode <mode>" after the state, and for the mode table the reason ("waits for the warm-up until
// <end>").
func IdentityText(kind string, s IdentityStatus) string {
	var out string
	switch s.State {
	case "active":
		out = "on (active"
	case "waits":
		reasons := map[string]string{"limit": "more callers than the limit"}
		switch kind {
		case IdentityKindK8s:
			reasons["gate"] = "the gate k8s/identity"
			reasons["capability"] = "the proxy version without the capability device/service-identity-signed"
			reasons["annotation"] = "no annotation magrathea.io/proxy-protocol: v2"
		case IdentityKindService:
			reasons["gate"] = "the gate services/identity"
			reasons["capability"] = "the agent of the host without the capability device/service-identity or " +
				"device/service-identity-tcp"
		}
		out = "on (waits: " + cmp.Or(reasons[s.Waits], s.Waits)
	default:
		return s.State
	}
	if m := IdentityModeText(kind, s.Mode, s.ModeReason, s.CertFromMs); m != "" {
		out += "; " + m
	}
	return out + ")"
}

// IdentityModeText is the mode of the identity of the caller (plan 77 §4.3): "mode certificate", "mode strict: only
// the table of the callers", or "mode table: waits for <reason>" (the gate, the warm-up with its end, or the
// capability of the kind); empty without a mode (off, or a node of an older release).
func IdentityModeText(kind, mode, reason string, certFromMs int64) string {
	switch mode {
	case "":
		return ""
	case "strict":
		return "mode strict: only the table of the callers"
	case "table":
	default:
		return "mode " + mode
	}
	// No comma in the text: the web GUI shows the part before the first comma of a state as its badge.
	var why string
	switch reason {
	case "":
		return "mode table"
	case "gate":
		why = "the gate services/identity-cert"
	case "warm-up":
		why = "the warm-up"
		if certFromMs > 0 {
			why += " until " + time.UnixMilli(certFromMs).UTC().Format(time.RFC3339)
		}
	case "capability":
		who := map[string]string{IdentityKindK8s: "the proxy version", IdentityKindWorkload: "each instance"}[kind]
		why = "the capability " + devfeature.ServiceIdentityCert + " of " + cmp.Or(who, "the agent of the host")
	default:
		why = reason
	}
	return "mode table: waits for " + why
}

// PutK8sClusterOp returns the operation of a new or changed cluster object.
func (c *Client) PutK8sClusterOp(ctx context.Context, s K8sClusterSpec) (*raftv1.PutK8SCluster, error) {
	if s.Name == "" {
		return nil, fmt.Errorf("a cluster needs a name")
	}
	k, l, err := c.K8sCluster(ctx, s.Name)
	if err != nil {
		return nil, err
	}
	var o *raftv1.PutK8SCluster
	if k != nil {
		// S-345: a change sends only the given fields; the state keeps the others (not the values of one node).
		o = &raftv1.PutK8SCluster{Id: k.GetCluster().GetId(), Name: s.Name}
	} else {
		if s.Issuer == "" || len(s.JWKS) == 0 || s.Profile == "" {
			return nil, fmt.Errorf("a new cluster needs the issuer, the keys (JWKS) and the profile")
		}
		id, err := NewK8sClusterID()
		if err != nil {
			return nil, err
		}
		o = &raftv1.PutK8SCluster{Id: id, Name: s.Name, Audience: "magrathea:" + l.GetNetworkId(),
			Operator: netdoc.DefaultK8sOperator, ProxyNamespace: netdoc.DefaultK8sProxyNamespace,
			NameTemplate: netdoc.DefaultK8sNameTemplate, MaxServices: netdoc.DefaultK8sMaxServices,
			Publish: netdoc.DefaultK8sPublish, ProxyKeys: netdoc.DefaultK8sProxyKeys}
	}
	set := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	set(&o.Issuer, s.Issuer)
	set(&o.Audience, s.Audience)
	set(&o.Operator, s.Operator)
	set(&o.ProxyNamespace, s.ProxyNamespace)
	set(&o.NameTemplate, s.NameTemplate)
	set(&o.Publish, s.Publish)
	set(&o.ProxyKeys, s.ProxyKeys)
	if s.MaxServices != 0 {
		o.MaxServices = s.MaxServices
	}
	if len(s.JWKS) > 0 {
		o.Jwks = s.JWKS
	}
	if s.Profile != "" {
		p, err := c.Profile(ctx, s.Profile)
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("no profile %s", s.Profile)
		}
		o.ProfileId = p.GetId()
	}
	if s.SetNamespaces || len(s.Namespaces) > 0 {
		var specs []K8sNamespaceSpec
		for _, n := range s.Namespaces {
			ns, err := ParseK8sNamespace(n)
			if err != nil {
				return nil, fmt.Errorf("the namespace %w", err)
			}
			specs = append(specs, ns)
		}
		if o.Namespaces, err = c.K8sNamespaces(ctx, specs); err != nil {
			return nil, err
		}
		// Plan 77 §4.6: an entry without the option identity-strict keeps the value of the state, only with the field
		// identity.
		for i, n := range o.Namespaces {
			for _, cur := range k.GetCluster().GetNamespaces() {
				if specs[i].IdentityStrict == nil && cur.GetNamespace() == n.GetNamespace() && len(n.GetIdentity()) > 0 {
					n.IdentityStrict = cur.GetIdentityStrict()
				}
			}
		}
	}
	if s.SetZoneNames || len(s.ZoneNames) > 0 {
		o.ZoneNames = slices.Compact(slices.Sorted(slices.Values(s.ZoneNames)))
	}
	// The fields of the Kubernetes names (16 to 18) exist only with the gate k8s/names: an older node refuses keep
	// of them, and without the gate they have their defaults (a form sends the defaults).
	names, err := c.featureEnabled(ctx, "k8s/names")
	if err != nil {
		return nil, err
	}
	o.GatewayApi, o.MaxNames = s.GatewayAPI, s.MaxNames
	if !names && o.GatewayApi == "off" {
		o.GatewayApi = ""
	}
	if !names && o.MaxNames == netdoc.DefaultK8sMaxNames {
		o.MaxNames = 0
	}
	if s.SetFreeLabels || len(s.FreeLabels) > 0 {
		o.FreeLabels = slices.Compact(slices.Sorted(slices.Values(s.FreeLabels)))
	}
	if k != nil {
		given := map[string]bool{"namespaces": s.SetNamespaces || len(s.Namespaces) > 0,
			"zone_names": s.SetZoneNames || len(s.ZoneNames) > 0, "free_labels": s.SetFreeLabels || len(s.FreeLabels) > 0}
		m := o.ProtoReflect()
		fields := m.Descriptor().Fields()
		for i := range fields.Len() {
			fd := fields.Get(i)
			n := fd.Number()
			if (n >= 3 && n <= 14 || names && n >= 16 && n <= 18) && !m.Has(fd) && !given[string(fd.Name())] {
				o.Keep = append(o.Keep, string(fd.Name()))
			}
		}
	}
	return o, nil
}

// K8sClusterRemoveOp returns the removal of a cluster object (it revokes the devices of its Services).
func (c *Client) K8sClusterRemoveOp(ctx context.Context, name string) (*raftv1.Operation, error) {
	k, _, err := c.K8sCluster(ctx, name)
	if err != nil {
		return nil, err
	}
	if k == nil {
		return nil, fmt.Errorf("no Kubernetes cluster %s", name)
	}
	return Op(&raftv1.RemoveK8SCluster{ClusterId: k.GetCluster().GetId()}), nil
}

// K8sRequestHash is the short hash of a waiting request of an operator (S-343): the frontends show it with the
// request, and the approval compares it, so that a newer request of the operator is not approved blind.
func K8sRequestHash(p *raftv1.PublishService) string {
	raw, _ := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// k8sApproval returns the waiting request of the Service ns/svc of the cluster k. request (K8sRequestHash; empty: no
// comparison) is the hash of the request that the person saw. A Service can have a waiting request for each source
// namespace (plan 59 §3.6): the hash selects one; without a hash, the Service must have only one.
func k8sApproval(k *apiv1.K8SClusterInfo, ns, svc, request string) (*raftv1.PublishService, error) {
	var found []*apiv1.K8SPendingRequest
	for _, p := range k.GetPending() {
		if p.GetNamespace() != ns || p.GetService() != svc {
			continue
		}
		r := p.GetRequest()
		if r.GetNamespace() != ns || r.GetService() != svc || r.GetClusterId() != k.GetCluster().GetId() {
			return nil, fmt.Errorf("the waiting request of the Service %s/%s is for another Service", ns, svc)
		}
		if request != "" && K8sRequestHash(r) == request {
			return r, nil
		}
		found = append(found, p)
	}
	switch {
	case len(found) == 0:
		return nil, fmt.Errorf("no waiting request of the Service %s/%s in the cluster %s", ns, svc,
			k.GetCluster().GetName())
	case request != "":
		var now []string
		for _, p := range found {
			now = append(now, K8sRequestHash(p.GetRequest()))
		}
		return nil, fmt.Errorf("the waiting request of the Service %s/%s changed (now %s, not %s): look at it again",
			ns, svc, strings.Join(now, ", "), request)
	case len(found) > 1:
		var src []string
		for _, p := range found {
			src = append(src, cmp.Or(p.GetSourceNamespace(), ns))
		}
		return nil, fmt.Errorf("the Service %s/%s has %d waiting requests (the source namespaces %s): give the hash "+
			"of one request", ns, svc, len(found), strings.Join(src, ", "))
	}
	return found[0].GetRequest(), nil
}

// K8sServiceOp returns the operation of admin k8s service approve|remove for the Service <namespace>/<service>:
// approve applies the request that waits (with request, the K8sRequestHash that the person saw: only that request);
// remove unpublishes the Service (it revokes its device).
func (c *Client) K8sServiceOp(ctx context.Context, cluster, service string, approve bool, request string) (*raftv1.Operation, error) {
	k, _, err := c.K8sCluster(ctx, cluster)
	if err != nil {
		return nil, err
	}
	if k == nil {
		return nil, fmt.Errorf("no Kubernetes cluster %s", cluster)
	}
	ns, svc, ok := strings.Cut(service, "/")
	if !ok || ns == "" || svc == "" {
		return nil, fmt.Errorf("the Service %q: use <namespace>/<service>", service)
	}
	if approve {
		r, err := k8sApproval(k, ns, svc, request)
		if err != nil {
			return nil, err
		}
		return Op(r), nil
	}
	for _, p := range k.GetPublications() {
		if pub := p.GetPublication(); pub.GetNamespace() == ns && pub.GetService() == svc {
			return Op(&raftv1.UnpublishService{PublicationId: pub.GetId()}), nil
		}
	}
	return nil, fmt.Errorf("no publication of the Service %s in the cluster %s", service, cluster)
}

// K8sChartValues returns the values of the Helm chart magrathea-k8s for a cluster (YAML): the network, the server
// nodes and the cluster.
func K8sChartValues(k *apiv1.K8SClusterInfo, l *apiv1.ListK8SClustersResponse) string {
	var b strings.Builder
	q := func(s string) string { return fmt.Sprintf("%q", s) }
	if len(l.GetFingerprint()) == 0 {
		b.WriteString("# The network values need the agent of this device: magrathea admin k8s cluster show on a Linux or\n" +
			"# macOS device of the network.\n")
	}
	fmt.Fprintf(&b, "magrathea:\n  network:\n    id: %s\n    fingerprint: %s\n    endpoints:\n", q(l.GetNetworkId()),
		q(hex.EncodeToString(l.GetFingerprint())))
	for _, e := range l.GetEndpoints() {
		fmt.Fprintf(&b, "      - %s\n", q(e))
	}
	b.WriteString("    pins:\n")
	for _, p := range l.GetPins() {
		fmt.Fprintf(&b, "      - %s\n", q(hex.EncodeToString(p)))
	}
	c := k.GetCluster()
	fmt.Fprintf(&b, "  cluster: %s\n  audience: %s\n", q(c.GetId()), q(c.GetAudience()))
	if ns, sa, _ := strings.Cut(c.GetOperator(), "/"); ns == c.GetProxyNamespace() {
		fmt.Fprintf(&b, "serviceAccount:\n  name: %s\n", q(sa))
	}
	fmt.Fprintf(&b, "proxyKeys: %s\n", q(c.GetProxyKeys()))
	return b.String()
}
