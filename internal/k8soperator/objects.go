package k8soperator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/k8sapi"
	"github.com/scm2342/magrathea/internal/k8sproxy"
	"go.yaml.in/yaml/v3"
)

// The annotations of a Service (plan 56 §7, §8).
const (
	annHostname = "magrathea.io/hostname"
	// annHostnames is a list of full names in the zone, with a comma between them (plan 59 §3.3).
	annHostnames = "magrathea.io/hostnames"
	annZoneName  = "magrathea.io/zone-name"
	annGroups    = "magrathea.io/groups"
	// annProxyProtocol v2: the proxy sends the header of the PROXY protocol version 2 to the backend (plan 59 §5).
	annProxyProtocol = "magrathea.io/proxy-protocol"
)

// The labels of the objects of a proxy. The namespace and the name of the Service are DNS labels, so they are valid
// label values.
const (
	labelApp         = "app.kubernetes.io/name"
	labelManagedBy   = "app.kubernetes.io/managed-by"
	labelPublication = "magrathea.io/publication"
	labelNamespace   = "magrathea.io/namespace"
	labelService     = "magrathea.io/service"
	appProxy         = "magrathea-proxy"
	managedBy        = "magrathea-operator"
	proxyHealthPort  = 8081
	proxyConfigFile  = "proxy.yaml"
)

// Service is a Service of Kubernetes (the fields that the operator reads).
type Service struct {
	Metadata k8sapi.ObjectMeta `json:"metadata"`
	Spec     struct {
		Type                          string            `json:"type"`
		LoadBalancerClass             string            `json:"loadBalancerClass,omitempty"`
		ClusterIP                     string            `json:"clusterIP,omitempty"`
		Selector                      map[string]string `json:"selector,omitempty"`
		AllocateLoadBalancerNodePorts *bool             `json:"allocateLoadBalancerNodePorts,omitempty"`
		Ports                         []ServicePort     `json:"ports,omitempty"`
	} `json:"spec"`
	Status struct {
		Conditions   []Condition `json:"conditions,omitempty"`
		LoadBalancer struct {
			Ingress []Ingress `json:"ingress,omitempty"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

// Ingress is an address of a load balancer in the status of a Service.
type Ingress struct {
	IP       string `json:"ip,omitempty"`
	IPMode   string `json:"ipMode,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

// ServicePort is a port of a Service.
type ServicePort struct {
	Name       string          `json:"name,omitempty"`
	Protocol   string          `json:"protocol,omitempty"` // TCP (default), UDP, SCTP
	Port       int             `json:"port"`
	TargetPort json.RawMessage `json:"targetPort,omitempty"` // a number or the name of a port of the pod
	NodePort   int             `json:"nodePort,omitempty"`
}

// Condition is a condition of the status of a Service (metav1.Condition).
type Condition struct {
	Type               string `json:"type"`
	Status             string `json:"status"` // True, False
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime"`
	Reason             string `json:"reason"`
	Message            string `json:"message"`
}

// ServiceList is a list of Services.
type ServiceList struct {
	Metadata k8sapi.ListMeta `json:"metadata"`
	Items    []Service       `json:"items"`
}

func (s *Service) key() string { return s.Metadata.Namespace + "/" + s.Metadata.Name }

// ours reports whether the Service has the class of Magrathea.
func (s *Service) ours() bool {
	return s.Spec.Type == "LoadBalancer" && s.Spec.LoadBalancerClass == Class && s.Metadata.DeletionTime == nil
}

// protocol is the protocol of a port in lower case (the default of Kubernetes is TCP).
func (p ServicePort) protocol() string {
	if p.Protocol == "" {
		return "tcp"
	}
	return strings.ToLower(p.Protocol)
}

// ports returns the ports of the publication (tcp and udp, sorted, without a duplicate) and the ports of another
// protocol (SCTP).
func (s *Service) ports() (out []*raftv1.K8SPort, other []string) {
	for _, p := range s.Spec.Ports {
		switch proto := p.protocol(); proto {
		case "tcp", "udp":
			if !slices.ContainsFunc(out, func(x *raftv1.K8SPort) bool { return x.Protocol == proto && x.Port == uint32(p.Port) }) {
				out = append(out, &raftv1.K8SPort{Protocol: proto, Port: uint32(p.Port)})
			}
		default:
			other = append(other, proto+"/"+strconv.Itoa(p.Port))
		}
	}
	slices.SortFunc(out, func(a, b *raftv1.K8SPort) int {
		if c := strings.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		return int(a.Port) - int(b.Port)
	})
	return out, other
}

// nodePorts reports whether the Service has node ports (plan 56 §10).
func (s *Service) nodePorts() bool {
	if s.Spec.AllocateLoadBalancerNodePorts != nil && !*s.Spec.AllocateLoadBalancerNodePorts {
		return slices.ContainsFunc(s.Spec.Ports, func(p ServicePort) bool { return p.NodePort != 0 })
	}
	return true
}

// groups returns the groups of the annotation, sorted, without a duplicate.
func (s *Service) groups() []string {
	var out []string
	for g := range strings.SplitSeq(s.Metadata.Annotations[annGroups], ",") {
		if g = strings.TrimSpace(g); g != "" && !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// publication is the PublishService of a Service, for the publication id and the ServiceAccount of its proxy. src is
// the source namespace (plan 59 §3.2: the namespace of the Gateway for a Service of a controller namespace), routes
// are the names of the routes of its Gateway (§3.4). With the annotation magrathea.io/hostnames, a route, or another
// source namespace, and the zone of the network (release 0.51), each name is an extra name with its source (§3.3),
// also the names of the annotations of plan 56; outside are the names that are not in the zone. A name of the Service
// comes before the same name of a route; dup are the names of the routes that the request does not have.
func (s *Service) publication(c *raftv1.PutK8SCluster, zone, id string, sa *k8sapi.ObjectMeta, src string,
	routes []*raftv1.K8SExtraName) (p *raftv1.PublishService, outside []string, dup []*raftv1.K8SExtraName) {
	ports, _ := s.ports()
	p = &raftv1.PublishService{Id: id, ClusterId: c.GetId(), Namespace: s.Metadata.Namespace, Service: s.Metadata.Name,
		ServiceUid: s.Metadata.UID, ServiceAccount: sa.Name, ServiceAccountUid: sa.UID, Ports: ports, Groups: s.groups()}
	if src != s.Metadata.Namespace {
		p.SourceNamespace = src
	}
	short := strings.TrimSpace(s.Metadata.Annotations[annHostname])
	zoneName := strings.TrimSpace(s.Metadata.Annotations[annZoneName])
	list := strings.TrimSpace(s.Metadata.Annotations[annHostnames])
	if zone == "" || list == "" && len(routes) == 0 && p.SourceNamespace == "" {
		p.ShortName, p.ZoneName = short, zoneName
		return p, nil, nil
	}
	var rel []string
	for n := range strings.SplitSeq(list, ",") {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n == "" {
			continue
		}
		if r, ok := strings.CutSuffix(n, "."+zone); ok && r != "" {
			rel = append(rel, r)
		} else if !slices.Contains(outside, n) {
			outside = append(outside, n)
		}
	}
	if short != "" {
		rel = append(rel, short+"."+c.GetName())
	}
	if zoneName != "" {
		rel = append(rel, zoneName)
	}
	slices.Sort(rel)
	for _, r := range slices.Compact(rel) {
		p.Names = append(p.Names, &raftv1.K8SExtraName{Name: r, SourceKind: "service",
			SourceNamespace: src, SourceObject: s.Metadata.Name})
	}
	for _, r := range routes {
		if slices.ContainsFunc(p.Names, func(n *raftv1.K8SExtraName) bool { return n.GetName() == r.GetName() }) {
			dup = append(dup, r)
			continue
		}
		p.Names = append(p.Names, r)
	}
	slices.SortFunc(p.Names, func(a, b *raftv1.K8SExtraName) int { return strings.Compare(a.GetName(), b.GetName()) })
	if len(p.Names) > maxRequestNames {
		dup = append(dup, p.Names[maxRequestNames:]...)
		p.Names = p.Names[:maxRequestNames]
	}
	return p, outside, dup
}

// maxRequestNames is the limit of the names of one request of the state machine.
const maxRequestNames = 1024

// proxyName is the name of the objects of the proxy of a publication: mg-k8p-<ULID in lower case>.
func proxyName(id string) string { return ids.K8sProxyName(id) }

// proxy is the input of the objects of one proxy.
type proxy struct {
	cfg     *Config
	cluster *raftv1.PutK8SCluster
	svc     *Service
	pub     *apiv1.K8SPublication
	sa      *k8sapi.ObjectMeta // the ServiceAccount: the owner of the other objects
	backend []any              // the egress peers of the backends (NetworkPolicyPeer)
	servers []any              // the egress peers of the server nodes and their ports (NetworkPolicyEgressRule)
}

func (p *proxy) name() string { return p.sa.Name }

func (p *proxy) labels() map[string]any {
	return map[string]any{labelApp: appProxy, labelManagedBy: managedBy, labelPublication: p.pub.GetPublication().GetId(),
		labelNamespace: p.svc.Metadata.Namespace, labelService: p.svc.Metadata.Name}
}

func (p *proxy) meta() map[string]any {
	return map[string]any{"name": p.name(), "namespace": p.cluster.GetProxyNamespace(), "labels": p.labels(),
		"ownerReferences": []any{map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "name": p.sa.Name,
			"uid": p.sa.UID, "controller": true}}}
}

func (p *proxy) secret() bool { return p.cluster.GetProxyKeys() == "secret" }

// config is the configuration file of the proxy.
func (p *proxy) config() (string, error) {
	c := k8sproxy.Config{Publication: p.pub.GetPublication().GetId(), TokenFile: k8sproxy.DefaultTokenFile,
		Backend: p.svc.Spec.ClusterIP, Keys: p.cluster.GetProxyKeys(), Health: ":" + strconv.Itoa(proxyHealthPort)}
	c.Network.Fingerprint, c.Network.Endpoints, c.Network.Pins = p.cfg.Network.Fingerprint, p.cfg.Network.Endpoints,
		p.cfg.Network.Pins
	if p.secret() {
		c.Secret = p.name()
	}
	c.ProxyProtocol = p.svc.proxyProtocol()
	for _, sp := range p.svc.Spec.Ports {
		if sp.protocol() == "tcp" || sp.protocol() == "udp" {
			c.Ports = append(c.Ports, k8sproxy.Port{Protocol: sp.protocol(), Port: uint16(sp.Port), Target: uint16(sp.Port)})
		}
	}
	b, err := yaml.Marshal(c)
	return string(b), err
}

// object is an object to apply: its API path and its content.
type object struct {
	path string
	body map[string]any
}

// objects returns the objects of the proxy in the order to apply (the StatefulSet last).
func (p *proxy) objects() ([]object, error) {
	ns, name := p.cluster.GetProxyNamespace(), p.name()
	conf, err := p.config()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(conf))
	var out []object
	out = append(out, object{"/api/v1/namespaces/" + ns + "/configmaps/" + name, map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap", "metadata": p.meta(), "data": map[string]any{proxyConfigFile: conf}}})
	if p.secret() {
		out = append(out,
			object{"/apis/rbac.authorization.k8s.io/v1/namespaces/" + ns + "/roles/" + name, map[string]any{
				"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": p.meta(),
				"rules": []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"},
					"resourceNames": []any{name}, "verbs": []any{"get", "update"}}}}},
			object{"/apis/rbac.authorization.k8s.io/v1/namespaces/" + ns + "/rolebindings/" + name, map[string]any{
				"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": p.meta(),
				"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": name, "namespace": ns}}}})
	}
	out = append(out, object{"/apis/networking.k8s.io/v1/namespaces/" + ns + "/networkpolicies/" + name,
		p.networkPolicy()})
	out = append(out, object{"/apis/apps/v1/namespaces/" + ns + "/statefulsets/" + name,
		p.statefulSet(hex.EncodeToString(sum[:8]))})
	return out, nil
}

// statefulSet is the StatefulSet of the proxy: one replica (plan 56 §9.4), the Pod Security Standard restricted.
func (p *proxy) statefulSet(confHash string) map[string]any {
	name := p.name()
	sel := map[string]any{labelApp: appProxy, labelPublication: p.pub.GetPublication().GetId()}
	probe := func(path string, period int) map[string]any {
		return map[string]any{"httpGet": map[string]any{"path": path, "port": "health"}, "periodSeconds": period}
	}
	return map[string]any{"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": p.meta(), "spec": map[string]any{
		"replicas": 1, "serviceName": name, "selector": map[string]any{"matchLabels": sel},
		"template": map[string]any{
			"metadata": map[string]any{"labels": p.labels(), "annotations": map[string]any{"checksum/config": confHash}},
			"spec": map[string]any{
				"serviceAccountName": name,
				// keys: secret needs the token of the API server for its Secret; memory needs no access to it.
				"automountServiceAccountToken": p.secret(),
				"enableServiceLinks":           false,
				"securityContext": map[string]any{"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
					"seccompProfile": map[string]any{"type": "RuntimeDefault"}},
				"containers": []any{map[string]any{
					"name": "proxy", "image": p.cfg.Proxy.Image, "imagePullPolicy": p.cfg.Proxy.ImagePullPolicy,
					"args":           []any{"k8s", "proxy", "-config", "/etc/magrathea/" + proxyConfigFile},
					"ports":          []any{map[string]any{"name": "health", "containerPort": proxyHealthPort}},
					"readinessProbe": probe("/readyz", 5), "livenessProbe": probe("/healthz", 30),
					"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
						"capabilities": map[string]any{"drop": []any{"ALL"}}},
					"resources": p.cfg.Proxy.Resources,
					"volumeMounts": []any{
						map[string]any{"name": "config", "mountPath": "/etc/magrathea", "readOnly": true},
						map[string]any{"name": "token", "mountPath": "/var/run/secrets/magrathea", "readOnly": true}},
				}},
				"volumes": []any{
					map[string]any{"name": "config", "configMap": map[string]any{"name": name}},
					map[string]any{"name": "token", "projected": map[string]any{"sources": []any{map[string]any{
						"serviceAccountToken": map[string]any{"audience": p.cluster.GetAudience(),
							"expirationSeconds": 600, "path": "token"}}}}}},
			}}}}
}

// networkPolicy is the NetworkPolicy of the proxy (plan 56 §10): TCP egress only to the backends of its Service and
// to the server nodes, UDP egress for Nebula, ingress only to the health port.
func (p *proxy) networkPolicy() map[string]any {
	var backendPorts []any
	for _, sp := range p.svc.Spec.Ports {
		if sp.protocol() != "tcp" {
			continue
		}
		port := any(sp.Port)
		if len(sp.TargetPort) > 0 {
			var v any
			if json.Unmarshal(sp.TargetPort, &v) == nil {
				if f, ok := v.(float64); ok {
					port = int(f)
				} else if s, ok := v.(string); ok && s != "" {
					port = s
				}
			}
		}
		backendPorts = append(backendPorts, map[string]any{"protocol": "TCP", "port": port})
	}
	egress := []any{map[string]any{"ports": []any{map[string]any{"protocol": "UDP"}}}}
	if len(backendPorts) > 0 && len(p.backend) > 0 {
		egress = append(egress, map[string]any{"to": p.backend, "ports": backendPorts})
	}
	egress = append(egress, p.servers...)
	return map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": p.meta(),
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": map[string]any{labelApp: appProxy,
				labelPublication: p.pub.GetPublication().GetId()}},
			"policyTypes": []any{"Ingress", "Egress"},
			"ingress": []any{map[string]any{"ports": []any{map[string]any{"protocol": "TCP",
				"port": proxyHealthPort}}}},
			"egress": egress,
		}}
}

// backendPeers returns the egress peers of the backends of a Service: its pods (by the selector) in its namespace.
func backendPeers(svc *Service) []any {
	sel := map[string]any{}
	for k, v := range svc.Spec.Selector {
		sel[k] = v
	}
	return []any{map[string]any{
		"namespaceSelector": map[string]any{"matchLabels": map[string]any{
			"kubernetes.io/metadata.name": svc.Metadata.Namespace}},
		"podSelector": map[string]any{"matchLabels": sel}}}
}

// EndpointSlice is an EndpointSlice (the addresses and the ports).
type EndpointSlice struct {
	Endpoints []struct {
		Addresses []string `json:"addresses"`
	} `json:"endpoints"`
	Ports []struct {
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
	} `json:"ports"`
}

// EndpointSliceList is a list of EndpointSlices.
type EndpointSliceList struct {
	Items []EndpointSlice `json:"items"`
}

func endpointAddrs(slices []EndpointSlice) []netip.Addr {
	var out []netip.Addr
	for _, s := range slices {
		for _, e := range s.Endpoints {
			for _, a := range e.Addresses {
				if ip, err := netip.ParseAddr(a); err == nil {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// ipPeers returns a NetworkPolicyPeer with an ipBlock for each address (sorted, without a duplicate).
func ipPeers(addrs []netip.Addr) []any {
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	addrs = slices.Compact(addrs)
	var out []any
	for _, a := range addrs {
		out = append(out, map[string]any{"ipBlock": map[string]any{"cidr": netip.PrefixFrom(a, a.BitLen()).String()}})
	}
	return out
}

// serverRules returns the egress rules to the API endpoints of the server nodes (the addresses of their hosts) and to
// the API server of the cluster (keys: secret).
func serverRules(endpoints []string, lookup func(string) ([]netip.Addr, error), apiServer []EndpointSlice) []any {
	byPort := map[int][]netip.Addr{}
	for _, e := range endpoints {
		u, err := url.Parse(e)
		if err != nil {
			continue
		}
		port := 443
		if s := u.Port(); s != "" {
			port, _ = strconv.Atoi(s)
		}
		host := u.Hostname()
		if ip, err := netip.ParseAddr(host); err == nil {
			byPort[port] = append(byPort[port], ip)
		} else if ips, err := lookup(host); err == nil {
			byPort[port] = append(byPort[port], ips...)
		}
	}
	for _, s := range apiServer {
		for _, p := range s.Ports {
			byPort[p.Port] = append(byPort[p.Port], endpointAddrs([]EndpointSlice{s})...)
		}
	}
	ports := make([]int, 0, len(byPort))
	for p := range byPort {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	var out []any
	for _, port := range ports {
		if peers := ipPeers(byPort[port]); len(peers) > 0 {
			out = append(out, map[string]any{"to": peers, "ports": []any{map[string]any{"protocol": "TCP", "port": port}}})
		}
	}
	return out
}

// lookupHost resolves a host name to its addresses.
func lookupHost(host string) ([]netip.Addr, error) {
	names, err := net.LookupHost(host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, n := range names {
		if ip, err := netip.ParseAddr(n); err == nil {
			out = append(out, ip.Unmap())
		}
	}
	return out, nil
}

// proxyProtocol returns v2 when the Service asks for the header of the PROXY protocol version 2, else "".
func (s *Service) proxyProtocol() string {
	if strings.EqualFold(strings.TrimSpace(s.Metadata.Annotations[annProxyProtocol]), "v2") {
		return "v2"
	}
	return ""
}

// proxyProtocolWarnings adds the warnings of the annotation magrathea.io/proxy-protocol (plan 59 §5): a value that is
// not v2, and the header with node ports (each pod and node of the cluster can send a false header there).
func proxyProtocolWarnings(s *Service, w map[string]string) {
	v := strings.TrimSpace(s.Metadata.Annotations[annProxyProtocol])
	switch {
	case v == "":
	case s.proxyProtocol() == "":
		w["ProtocolNotSupported"] = "the PROXY protocol " + v + " is not supported: only v2; the proxy sends no header"
	case s.nodePorts():
		w["ProxyProtocolNodePorts"] = "the Service has node ports: each node and pod of the cluster can send a false " +
			"PROXY header to the backend there; set spec.allocateLoadBalancerNodePorts: false"
	}
}
