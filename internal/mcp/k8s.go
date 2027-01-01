package mcp

// The tools of the Kubernetes clusters (release 0.47, plan 56 step e): the read list_k8s_clusters (admin k8s cluster
// list|show and admin k8s service list|show), and the proposals of a cluster object and of the removal of a
// publication. Not here (the guard rail of a publication): admin k8s service approve, which applies the PublishService
// of the operator; only the operator proposes it, and only a person approves it.

import (
	"cmp"
	"context"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// backendK8s are the functions of the Backend for the Kubernetes clusters (admin.Client has them).
type backendK8s interface {
	K8sClusters(ctx context.Context) (*apiv1.ListK8SClustersResponse, error)
	PutK8sClusterOp(ctx context.Context, s admin.K8sClusterSpec) (*raftv1.PutK8SCluster, error)
	K8sClusterRemoveOp(ctx context.Context, name string) (*raftv1.Operation, error)
	K8sServiceOp(ctx context.Context, cluster, service string, approve bool, request string) (*raftv1.Operation, error)
}

// addK8s adds the tools of the Kubernetes clusters.
func addK8s(s *mcp.Server, t *tools) {
	addRead(s, "list_k8s_clusters", "The Kubernetes clusters: the issuer, the audience, the operator, the"+
		" proxy namespace, the profile, the scope (the namespaces with their groups, short names, kind, zone names and"+
		" wildcard parents, and each entry in the syntax of the namespaces of propose_k8s_cluster_put; that input"+
		" replaces the list: give each entry again), the zone names, the limits, the key report of the operator, the published Services with their devices, addresses, names and"+
		" the last presence (stale after 24 hours), the requests that wait for an approval, and the values of the Helm"+
		" chart magrathea-k8s."+untrusted, t.listK8sClusters)
	addPropose(s, t, "propose_k8s_cluster_put", "Propose a new Kubernetes cluster object, or changes of one (as"+
		" `magrathea admin k8s cluster put`). A new cluster needs the issuer, the JWKS (the public signing keys:"+
		" `kubectl get --raw /openid/v1/jwks`) and the profile (strict outbound, no other devices). An empty value keeps"+
		" the value of an existing cluster; namespaces and zone_names replace the lists (replace_namespaces and"+
		" replace_zone_names with an empty list empty them). The cluster then makes devices without a person: a"+
		" critical change."+proposeNote, false, t.proposeK8sClusterPut)
	addPropose(s, t, "propose_k8s_cluster_remove", "Propose the removal of a Kubernetes cluster object: it revokes the"+
		" devices of all its Services."+proposeNote, true, t.proposeK8sClusterRemove)
	addPropose(s, t, "propose_k8s_service_remove", "Propose the removal of the publication of a Kubernetes Service"+
		" (unpublish): it revokes the device of the Service. The operator publishes it again while the Service is"+
		" in the cluster."+proposeNote, true, t.proposeK8sServiceRemove)
}

// K8sClusterList is the result of list_k8s_clusters.
type K8sClusterList struct {
	Clusters    []K8sCluster `json:"clusters"`
	NetworkID   string       `json:"network_id"`
	Fingerprint string       `json:"fingerprint"`
	Endpoints   []string     `json:"endpoints"`
	Pins        []string     `json:"tls_pins"` // hex
}

// K8sCluster is a cluster of list_k8s_clusters.
type K8sCluster struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	Issuer             string              `json:"issuer"`
	PinnedKeys         int                 `json:"pinned_jwks_bytes"`
	Audience           string              `json:"audience"`
	Operator           string              `json:"operator"`
	ProxyNamespace     string              `json:"proxy_namespace"`
	Profile            string              `json:"profile"`
	Namespaces         []K8sNamespace      `json:"namespaces"`
	NameTemplate       string              `json:"name_template"`
	ZoneNames          []string            `json:"zone_names"`
	MaxServices        uint32              `json:"max_services"`
	Publish            string              `json:"publish"`
	ProxyKeys          string              `json:"proxy_keys"`
	GatewayAPI         string              `json:"gateway_api"`          // off or on: the names of the routes of the Gateway API
	MaxNames           uint32              `json:"max_names"`            // the extra names of all publications
	FreeLabels         []string            `json:"free_labels"`          // labels below the cluster label for the patterns of the namespaces
	KeyReport          string              `json:"key_report,omitempty"` // the time of the last report of the operator
	UnpinnedKeyIDs     []string            `json:"unpinned_key_ids,omitempty"`
	UnusedPinnedKeyIDs []string            `json:"unused_pinned_key_ids,omitempty"`
	Services           []K8sService        `json:"services"`
	Waiting            []K8sWaitingRequest `json:"waiting"`
	ChartValues        string              `json:"chart_values"`
}

// K8sNamespace is an entry of the scope of a cluster: each field of the entry, and the entry in the syntax of the
// input namespaces of propose_k8s_cluster_put (S-439: a proposal from the list keeps each field).
type K8sNamespace struct {
	Namespace  string   `json:"namespace"`
	Kind       string   `json:"kind"` // services, routes or controller
	Groups     []string `json:"groups"`
	ShortNames []string `json:"short_names"`
	ZoneNames  []string `json:"zone_names,omitempty"`
	Wildcards  []string `json:"wildcards,omitempty"` // the parents of the wildcard names below the cluster label
	// Identity: the Services (names or patterns) whose backends get the identity of the caller.
	Identity []string `json:"identity,omitempty"`
	// IdentityStrict: the Services with identity: strict (plan 77 §4.6); MCP reads it and does not set it.
	IdentityStrict []string `json:"identity_strict,omitempty"`
	Entry          string   `json:"entry"`
}

// K8sNameResult is the result of an extra name of a publication.
type K8sNameResult struct {
	Name   string `json:"name"`             // relative to the zone
	Source string `json:"source"`           // <service|route> <namespace>/<object>
	Result string `json:"result"`           // applied, waiting or refused
	Reason string `json:"reason,omitempty"` // NamePending, NameNotPermitted, NameConflict, LimitReached, NameTooLong
	// An applied wildcard: the active devices whose agent does not read wildcards (they do not get the name).
	WithoutWildcard uint32 `json:"without_wildcard,omitempty"`
}

// K8sService is a published Service.
type K8sService struct {
	Publication string   `json:"publication"`
	Service     string   `json:"service"` // <namespace>/<service>
	UID         string   `json:"service_uid"`
	Account     string   `json:"proxy_service_account"`
	AccountUID  string   `json:"proxy_service_account_uid"`
	Ports       []string `json:"ports"`
	Groups      []string `json:"groups"`
	ShortName   string   `json:"short_name,omitempty"`
	ZoneName    string   `json:"zone_name,omitempty"`
	Device      string   `json:"device_id,omitempty"` // empty before the first enrollment of the proxy
	Address4    string   `json:"address4,omitempty"`
	Address6    string   `json:"address6,omitempty"`
	Names       []string `json:"names"`
	// The source namespace of a Service of a controller namespace (the namespace of its Gateway), and the result of
	// each extra name.
	SourceNamespace string          `json:"source_namespace,omitempty"`
	NameResults     []K8sNameResult `json:"name_results,omitempty"`
	LastSeen        string          `json:"last_seen,omitempty"`
	Stale           bool            `json:"stale"`
	// Identity is the effective identity of the caller for the backend: on (active), on (waits: <reason>) or off.
	Identity string `json:"identity,omitempty"`
	// Plan 77 §4.3: the mode (certificate, table or strict), the reason of the mode table (gate, warm-up or
	// capability) and the end of the warm-up.
	IdentityMode       string `json:"identity_mode,omitempty"`
	IdentityModeReason string `json:"identity_mode_reason,omitempty"`
	IdentityCertFrom   string `json:"identity_cert_from,omitempty"`
}

// K8sWaitingRequest is a request of the operator that waits for an admin.
type K8sWaitingRequest struct {
	Service string `json:"service"` // <namespace>/<service>
	Reason  string `json:"reason"`  // Pending or NamePending
	// The request: the groups, the short name and the name in the zone that it asks for.
	Groups    []string `json:"groups"`
	ShortName string   `json:"short_name,omitempty"`
	ZoneName  string   `json:"zone_name,omitempty"`
	// NamePending of extra names: the names of one source namespace that wait.
	SourceNamespace string          `json:"source_namespace,omitempty"`
	Names           []K8sNameResult `json:"names,omitempty"`
}

func (t *tools) listK8sClusters(ctx context.Context, _ none) (K8sClusterList, error) {
	l, err := t.b.K8sClusters(ctx)
	if err != nil {
		return K8sClusterList{}, err
	}
	gs, err := t.b.Groups(ctx)
	if err != nil {
		return K8sClusterList{}, err
	}
	group := map[string]string{}
	for _, g := range gs {
		group[g.GetId()] = g.GetName()
	}
	out := K8sClusterList{Clusters: []K8sCluster{}, NetworkID: l.GetNetworkId(),
		Fingerprint: hex.EncodeToString(l.GetFingerprint()), Endpoints: l.GetEndpoints()}
	for _, p := range l.GetPins() {
		out.Pins = append(out.Pins, hex.EncodeToString(p))
	}
	now := time.Now()
	for _, k := range l.GetClusters() {
		c := k.GetCluster()
		kc := K8sCluster{ID: c.GetId(), Name: c.GetName(), Issuer: c.GetIssuer(), PinnedKeys: len(c.GetJwks()),
			Audience: c.GetAudience(), Operator: c.GetOperator(), ProxyNamespace: c.GetProxyNamespace(),
			Profile: k.GetProfile(), Namespaces: []K8sNamespace{}, NameTemplate: c.GetNameTemplate(),
			ZoneNames: c.GetZoneNames(), MaxServices: c.GetMaxServices(), Publish: c.GetPublish(),
			ProxyKeys: c.GetProxyKeys(), UnpinnedKeyIDs: cleanAll(k.GetUnpinnedKeyIds()),
			UnusedPinnedKeyIDs: cleanAll(k.GetUnusedPinnedKeyIds()), Services: []K8sService{}, Waiting: []K8sWaitingRequest{},
			ChartValues: admin.K8sChartValues(k, l), GatewayAPI: cmp.Or(c.GetGatewayApi(), "off"),
			MaxNames: cmp.Or(c.GetMaxNames(), 500), FreeLabels: c.GetFreeLabels()}
		if k.GetReportMs() != 0 {
			kc.KeyReport = time.UnixMilli(k.GetReportMs()).UTC().Format(time.RFC3339)
		}
		for _, n := range c.GetNamespaces() {
			e := K8sNamespace{Namespace: n.GetNamespace(), Kind: cmp.Or(n.GetKind(), "services"), Groups: []string{},
				ShortNames: n.GetShortNames(), ZoneNames: n.GetZoneNames(), Wildcards: n.GetWildcards(),
				Identity: n.GetIdentity(), IdentityStrict: n.GetIdentityStrict(), Entry: admin.K8sNamespaceText(n, group)}
			for _, id := range n.GetGroupIds() {
				e.Groups = append(e.Groups, group[id])
			}
			kc.Namespaces = append(kc.Namespaces, e)
		}
		for _, p := range k.GetPublications() {
			pub := p.GetPublication()
			s := K8sService{Publication: pub.GetId(), Service: pub.GetNamespace() + "/" + pub.GetService(),
				UID: pub.GetServiceUid(), Account: pub.GetServiceAccount(), AccountUID: pub.GetServiceAccountUid(),
				Ports: k8sPorts(pub), Groups: pub.GetGroups(), ShortName: pub.GetShortName(), ZoneName: pub.GetZoneName(),
				Device: p.GetDeviceId(), Address4: p.GetAddress4(), Address6: p.GetAddress6(), Names: p.GetNames(),
				Stale: admin.K8sPublicationStale(p, now), SourceNamespace: pub.GetSourceNamespace(),
				Identity:     admin.K8sIdentityText(p.GetIdentity(), p.GetIdentityWaits()),
				IdentityMode: p.GetIdentityMode(), IdentityModeReason: p.GetIdentityModeReason(),
				IdentityCertFrom: ms(p.GetIdentityCertFromMs())}
			for _, r := range p.GetNameResults() {
				nr := k8sNameResult(r.GetName(), r.GetResult(), r.GetReason())
				nr.WithoutWildcard = r.GetWithoutWildcard()
				s.NameResults = append(s.NameResults, nr)
			}
			if p.GetLastSeenMs() != 0 {
				s.LastSeen = time.UnixMilli(p.GetLastSeenMs()).UTC().Format(time.RFC3339)
			}
			kc.Services = append(kc.Services, s)
		}
		for _, w := range k.GetPending() {
			r := w.GetRequest()
			wr := K8sWaitingRequest{Service: w.GetNamespace() + "/" + w.GetService(), Reason: w.GetReason(),
				Groups: r.GetGroups(), ShortName: r.GetShortName(), ZoneName: r.GetZoneName(),
				SourceNamespace: w.GetSourceNamespace()}
			for _, n := range r.GetNames() {
				wr.Names = append(wr.Names, k8sNameResult(n, "waiting", w.GetReason()))
			}
			kc.Waiting = append(kc.Waiting, wr)
		}
		out.Clusters = append(out.Clusters, kc)
	}
	return out, nil
}

// k8sNameResult is an extra name with its source and result.
func k8sNameResult(n *raftv1.K8SExtraName, result, reason string) K8sNameResult {
	return K8sNameResult{Name: n.GetName(), Source: n.GetSourceKind() + " " + n.GetSourceNamespace() + "/" +
		n.GetSourceObject(), Result: result, Reason: reason}
}

// k8sPorts returns the ports of a publication as <protocol>/<port>.
func k8sPorts(p *raftv1.PublishService) []string {
	out := []string{}
	for _, x := range p.GetPorts() {
		out = append(out, x.GetProtocol()+"/"+strconv.FormatUint(uint64(x.GetPort()), 10))
	}
	return out
}

// K8sClusterInput is the input of propose_k8s_cluster_put.
type K8sClusterInput struct {
	Name              string   `json:"name" jsonschema:"the cluster label: a DNS label, unique in the network; it does not change"`
	Issuer            string   `json:"issuer,omitempty" jsonschema:"the iss of the ServiceAccount tokens"`
	JWKS              string   `json:"jwks,omitempty" jsonschema:"the public signing keys of the cluster (a JSON Web Key Set)"`
	Profile           string   `json:"profile,omitempty" jsonschema:"the profile of the devices of the Services; it does not change"`
	Namespaces        []string `json:"namespaces,omitempty" jsonschema:"the scope: <namespace>[:<group>,...[:<short name>,...]][:kind=services|routes|controller][:zone-names=<name>,...][:wildcards=<parent>,...][:identity=<service>,...][:identity-strict=<service>,...]; * for each other namespace; identity= gives the identity of the caller to the backends of these Services (the cluster learns the logins and devices of the callers); identity-strict= gives it to these Services only from the table of the callers (without the option, an entry keeps its current value)"`
	ReplaceNamespaces bool     `json:"replace_namespaces,omitempty" jsonschema:"replace the scope also with an empty list (no Service)"`
	ZoneNames         []string `json:"zone_names,omitempty" jsonschema:"names or patterns directly in the zone without an approval"`
	ReplaceZoneNames  bool     `json:"replace_zone_names,omitempty" jsonschema:"replace the zone names also with an empty list"`
	Audience          string   `json:"audience,omitempty" jsonschema:"the audience of the tokens (default magrathea:<network ID>)"`
	Operator          string   `json:"operator,omitempty" jsonschema:"the ServiceAccount of the operator: <namespace>/<name>"`
	ProxyNamespace    string   `json:"proxy_namespace,omitempty" jsonschema:"the namespace of the operator and the proxies"`
	NameTemplate      string   `json:"name_template,omitempty" jsonschema:"{svc}.{ns}, {ns}-{svc} or {svc}"`
	Publish           string   `json:"publish,omitempty" jsonschema:"auto or approval" enum:"auto,approval"`
	ProxyKeys         string   `json:"proxy_keys,omitempty" jsonschema:"memory or secret"`
	MaxServices       uint32   `json:"max_services,omitempty" jsonschema:"the maximum number of Services (1 to 1000)"`
	GatewayAPI        string   `json:"gateway_api,omitempty" jsonschema:"on: the cluster can publish the names of the routes of the Gateway API; off" enum:"on,off"`
	MaxNames          uint32   `json:"max_names,omitempty" jsonschema:"the maximum number of extra names of all Services (1 to 10000)"`
	FreeLabels        []string `json:"free_labels,omitempty" jsonschema:"labels below the cluster label that the namespaces share by their short names"`
	ReplaceFreeLabels bool     `json:"replace_free_labels,omitempty" jsonschema:"replace the free labels also with an empty list"`
}

func (t *tools) proposeK8sClusterPut(ctx context.Context, in K8sClusterInput) ([]*raftv1.Operation, error) {
	o, err := t.b.PutK8sClusterOp(ctx, admin.K8sClusterSpec{Name: in.Name, Issuer: in.Issuer, Audience: in.Audience,
		Operator: in.Operator, ProxyNamespace: in.ProxyNamespace, Profile: in.Profile, NameTemplate: in.NameTemplate,
		Publish: in.Publish, ProxyKeys: in.ProxyKeys, JWKS: []byte(in.JWKS), MaxServices: in.MaxServices,
		Namespaces: in.Namespaces, ZoneNames: in.ZoneNames, SetNamespaces: in.ReplaceNamespaces,
		SetZoneNames: in.ReplaceZoneNames, GatewayAPI: in.GatewayAPI, MaxNames: in.MaxNames, FreeLabels: in.FreeLabels,
		SetFreeLabels: in.ReplaceFreeLabels})
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{admin.Op(o)}, nil
}

// K8sClusterName is the input of propose_k8s_cluster_remove.
type K8sClusterName struct {
	Name string `json:"name" jsonschema:"the name of the cluster"`
}

func (t *tools) proposeK8sClusterRemove(ctx context.Context, in K8sClusterName) ([]*raftv1.Operation, error) {
	op, err := t.b.K8sClusterRemoveOp(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{op}, nil
}

// K8sServiceRef is the input of propose_k8s_service_remove.
type K8sServiceRef struct {
	Cluster string `json:"cluster" jsonschema:"the name of the cluster"`
	Service string `json:"service" jsonschema:"the Service: <namespace>/<service>"`
}

func (t *tools) proposeK8sServiceRemove(ctx context.Context, in K8sServiceRef) ([]*raftv1.Operation, error) {
	op, err := t.b.K8sServiceOp(ctx, in.Cluster, in.Service, false, "")
	if err != nil {
		return nil, err
	}
	return []*raftv1.Operation{op}, nil
}
