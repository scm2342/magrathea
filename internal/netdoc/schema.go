// Package netdoc is the network document of plan 43 (ADR-0073): the network configuration as one YAML text that an
// admin keeps in git. It has the schema of the object types, the strict parser, the canonical writer and the
// difference. It does not read the state (the export is in internal/fsm): the OpenTofu provider of plan 45 imports
// this package without SQLite.
package netdoc

// Version is the version of the document format that this package reads and writes (the gate config/document-1).
const Version = 1

// MaxSize is the largest document (plan 43 §3.5).
const MaxSize = 512 * 1024

// The object types of version 1, in the order of the canonical form (plan 43 §2.2). Each top-level key of a document
// is one type; a type that is not in the document gets no operation.
const (
	TypePolicy        = "policy"
	TypeGroups        = "groups"
	TypeMemberships   = "memberships"
	TypeProfiles      = "profiles"
	TypeDNS           = "dns"
	TypeRoutes        = "routes"
	TypeExits         = "exits"
	TypeSettings      = "settings"
	TypeNodes         = "nodes"
	TypeIdps          = "idps"
	TypeIdentityRules = "identityRules"
	TypeOptions       = "options"
	TypeK8sClusters   = "k8sClusters"
	TypeWireGuard     = "wireguard"
	TypeServices      = "services"
	TypeWorkloads     = "workloadClasses" // release 0.58 (plan 73 §12)
)

// Types are the object types in the order of the canonical form.
var Types = []string{TypePolicy, TypeGroups, TypeMemberships, TypeProfiles, TypeDNS, TypeRoutes, TypeExits,
	TypeSettings, TypeNodes, TypeIdps, TypeIdentityRules, TypeOptions, TypeK8sClusters, TypeWireGuard,
	TypeServices, TypeWorkloads}

// Document is a network document. A nil field is a type that the document does not control; Present lists the types
// of the document (also an empty one: `groups: {}` deletes all groups, plan 43 §5).
type Document struct {
	Version       int
	Network       string
	Policy        *string
	Groups        map[string]Group
	Memberships   map[string][]string // the group name → the logins of its users
	Profiles      map[string]Profile
	DNS           *DNS
	Routes        map[string]Route
	Exits         *Exits
	Settings      *Settings
	Nodes         map[string]Node
	Idps          map[string]Idp
	IdentityRules *string
	Options       *Options
	K8sClusters   map[string]K8sCluster
	WireGuard     *WireGuard
	Services      *Services
	Workloads     map[string]WorkloadClass // the name of the class → the class
}

// Group is a group: its description, the IdP mapping of an IdP-managed group (plan 32 §7.5), and the limits of the
// group layer of the user devices of its users (SetIdleLimit of the group, plan 68 §4.1).
type Group struct {
	Description string    `yaml:"description,omitempty"`
	Idp         string    `yaml:"idp,omitempty"`        // the name of the IdP
	IdpValue    string    `yaml:"idpValue,omitempty"`   // the value of the group claim
	IdpApprove  bool      `yaml:"idpApprove,omitempty"` // the memberships of the IdP wait for an approval
	Idle        *Duration `yaml:"idle,omitempty"`       // the idle limit of the group layer; nil: no value; 0s: off
	Confirm     *Duration `yaml:"confirm,omitempty"`    // the confirmation limit of the group layer; as Idle
}

// Profile is a profile (PutProfile) with its idle limits (SetIdleLimit of the profile layer).
type Profile struct {
	ApprovalMode        string    `yaml:"approvalMode,omitempty"`
	Groups              []string  `yaml:"groups,omitempty"`
	Flags               []string  `yaml:"flags,omitempty"`
	OutageBudget        Duration  `yaml:"outageBudget,omitempty"`
	BootstrapLifetime   Duration  `yaml:"bootstrapLifetime,omitempty"`
	KeyRotation         Duration  `yaml:"keyRotation,omitempty"`
	MaxReplicaStaleness Duration  `yaml:"maxReplicaStaleness,omitempty"`
	StrictOutbound      bool      `yaml:"strictOutbound,omitempty"`
	EnrollWithoutQuorum bool      `yaml:"enrollWithoutQuorum,omitempty"`
	DebugPermitted      bool      `yaml:"debugPermitted,omitempty"`
	Idle                *Duration `yaml:"idle,omitempty"`    // the idle limit of its devices; nil: the network's; 0s: off
	Confirm             *Duration `yaml:"confirm,omitempty"` // the confirmation limit of its devices; as Idle
}

// DNS are the admin records of the overlay zone.
type DNS struct {
	Records []DNSRecord `yaml:"records"`
}

// DNSRecord is one admin record; name, type and value identify it.
type DNSRecord struct {
	Name  string `yaml:"name"`
	Type  string `yaml:"type"`
	Value string `yaml:"value"`
	TTL   uint32 `yaml:"ttl"` // seconds, 1 to 86400
}

// Route is a route to a site network.
type Route struct {
	CIDRs           []string  `yaml:"cidrs"`
	Gateways        []Gateway `yaml:"gateways,omitempty"`
	Routed          bool      `yaml:"routed,omitempty"`
	SiteConnections bool      `yaml:"siteConnections,omitempty"`
}

// Gateway is a gateway of a route or the host of an exit node: a device or a server node, by name.
type Gateway struct {
	Device string `yaml:"device,omitempty"`
	Node   string `yaml:"node,omitempty"`
	Weight uint32 `yaml:"weight,omitempty"` // a route: 1 to 100; 0: 1
}

// Exits are the exit nodes and the offers of the profiles and groups.
type Exits struct {
	Nodes  map[string]Gateway `yaml:"nodes,omitempty"` // the name → its host (Weight is not used)
	Offers []ExitOffer        `yaml:"offers,omitempty"`
}

// ExitOffer is the offer of a profile or a group (exactly one of them).
type ExitOffer struct {
	Profile           string   `yaml:"profile,omitempty"`
	Group             string   `yaml:"group,omitempty"`
	Mode              string   `yaml:"mode"`
	ExitNodes         []string `yaml:"exitNodes,omitempty"`
	KillSwitch        string   `yaml:"killSwitch,omitempty"`
	BlockLocalNetwork bool     `yaml:"blockLocalNetwork,omitempty"`
	Priority          int32    `yaml:"priority,omitempty"`
}

// Settings are the client settings of the layers network, profile and group (not the device layer, plan 43 §2.2).
type Settings struct {
	Network  map[string]Setting            `yaml:"network,omitempty"`
	Profiles map[string]map[string]Setting `yaml:"profiles,omitempty"`
	Groups   map[string]map[string]Setting `yaml:"groups,omitempty"`
}

// Setting is the entry of one key in one layer: a value (JSON), an override rule, and the priority of a group.
type Setting struct {
	Value    string `yaml:"value,omitempty"` // JSON, as `admin setting set`
	Rule     string `yaml:"rule,omitempty"`  // simple, advanced or locked
	Priority int32  `yaml:"priority,omitempty"`
}

// Node is the participant settings of an existing server node.
type Node struct {
	Groups         []string `yaml:"groups,omitempty"`
	StrictOutbound bool     `yaml:"strictOutbound,omitempty"`
	Relay          bool     `yaml:"relay,omitempty"`
}

// Idp is an OIDC identity provider. Its secrets are references (plan 43 §3.4).
type Idp struct {
	Issuer       string               `yaml:"issuer"`
	KeyClaim     string               `yaml:"keyClaim,omitempty"`
	LoginClaim   string               `yaml:"loginClaim,omitempty"`
	Coupling     string               `yaml:"coupling,omitempty"`
	InsecureHTTP bool                 `yaml:"insecureHttp,omitempty"`
	Clients      map[string]IdpClient `yaml:"clients"` // the kind (browser, device, web) → the client
	Settings     *IdpSettings         `yaml:"settings,omitempty"`
}

// IdpClient is a client of an IdP; a secret is only a reference.
type IdpClient struct {
	ID     string     `yaml:"id"`
	Auth   string     `yaml:"auth"` // none or secret
	Secret *SecretRef `yaml:"secret,omitempty"`
}

// SecretRef is a reference to a sealed secret in the state: idp/<IdP name>/<client kind>.
type SecretRef struct {
	Ref string `yaml:"ref"`
}

// IdpSettings are the settings of an IdP (plan 32 §2.9); a zero field is the default.
type IdpSettings struct {
	RefreshInterval    Duration `yaml:"refreshInterval,omitempty"`
	BrowserMaxAge      Duration `yaml:"browserMaxAge,omitempty"` // -1: off
	AuthMaxAge         Duration `yaml:"authMaxAge,omitempty"`
	UnreachableGrace   Duration `yaml:"unreachableGrace,omitempty"` // -1: unlimited
	UnreachableResume  string   `yaml:"unreachableResume,omitempty"`
	MassRefusalPercent uint32   `yaml:"massRefusalPercent,omitempty"`
	MassRefusalMin     uint32   `yaml:"massRefusalMin,omitempty"`
	LogoutEffect       string   `yaml:"logoutEffect,omitempty"`
	MaxIdpGroups       uint32   `yaml:"maxIdpGroups,omitempty"`
	ScimMassPercent    uint32   `yaml:"scimMassPercent,omitempty"`
	ScimMassMin        uint32   `yaml:"scimMassMin,omitempty"`
	ScimMassWindow     Duration `yaml:"scimMassWindow,omitempty"`
}

// Options are the network options. Each option is a named object without a deletion (as a profile): an option that
// is not in the document stays as it is (several options have a default that is not the zero value, for example
// presence on). The export writes each option.
type Options struct {
	OtlpEndpoint         *string      `yaml:"otlpEndpoint,omitempty"`
	AuditRetention       *Duration    `yaml:"auditRetention,omitempty"`
	DebugAllowed         *bool        `yaml:"debugAllowed,omitempty"`
	Presence             *bool        `yaml:"presence,omitempty"`
	PathReports          *PathReports `yaml:"pathReports,omitempty"`
	RequestAccess        *bool        `yaml:"requestAccess,omitempty"`
	UnmanagedMaxLifetime *Duration    `yaml:"unmanagedMaxLifetime,omitempty"`
	Idle                 *NetworkIdle `yaml:"idle,omitempty"`
	Lifecycle            *Lifecycle   `yaml:"lifecycle,omitempty"`
	NodeRouting          *bool        `yaml:"nodeRouting,omitempty"`
	MaxDevicesPerUser    *int64       `yaml:"maxDevicesPerUser,omitempty"` // plan 70 §10a; 0: no limit
}

// PathReports are the reports of the live paths (plan 34): one option (SetPathReports sets both).
type PathReports struct {
	Enabled bool     `yaml:"enabled"` // not "on": YAML 1.1 reads it as a boolean (the writer would quote it)
	History Duration `yaml:"history"`
}

// NetworkIdle are the idle and confirmation limits of the network (plan 35): one option (SetNetworkIdle sets all four;
// 0s: off).
type NetworkIdle struct {
	User           Duration `yaml:"user"`
	Service        Duration `yaml:"service"`
	ConfirmUser    Duration `yaml:"confirmUser"`
	ConfirmService Duration `yaml:"confirmService"`
}

// Lifecycle are the settings of auto-restricted and of the expiry of pending devices: one option (SetDeviceLifecycle).
type Lifecycle struct {
	Restricted         Duration `yaml:"restricted"`
	PendingExpiry      Duration `yaml:"pendingExpiry"`
	RestrictedForUsers bool     `yaml:"restrictedForUsers"`
}

// The defaults of an IdP that a client fills in (internal/admin): the canonical form leaves them out, and the plan
// (step b) fills them in for a document without them.
const (
	DefaultKeyClaim   = "sub"
	DefaultLoginClaim = "preferred_username"
	DefaultCoupling   = "account"
)

// K8sCluster is a Kubernetes cluster (PutK8sCluster): its keys, its profile and the scope of its Services. Each
// field with omitempty has a default (the constants DefaultK8s…). The audience has no default: it has the network ID.
type K8sCluster struct {
	Issuer         string                  `yaml:"issuer"`
	JWKS           string                  `yaml:"jwks"`     // the public keys of the cluster (JSON)
	Audience       string                  `yaml:"audience"` // magrathea:<network ID>
	Profile        string                  `yaml:"profile"`  // the name of the profile; it does not change
	Operator       string                  `yaml:"operator,omitempty"`
	ProxyNamespace string                  `yaml:"proxyNamespace,omitempty"`
	NameTemplate   string                  `yaml:"nameTemplate,omitempty"`
	MaxServices    uint32                  `yaml:"maxServices,omitempty"`
	Publish        string                  `yaml:"publish,omitempty"`
	ProxyKeys      string                  `yaml:"proxyKeys,omitempty"`
	ZoneNames      []string                `yaml:"zoneNames,omitempty"`
	Namespaces     map[string]K8sNamespace `yaml:"namespaces,omitempty"` // the namespace (or *) → its scope
	// The Kubernetes names (the gate k8s/names): the Gateway API (off, on), the limit of the extra names of the
	// cluster, the free labels below the cluster label.
	GatewayAPI string   `yaml:"gatewayApi,omitempty"`
	MaxNames   uint32   `yaml:"maxNames,omitempty"`
	FreeLabels []string `yaml:"freeLabels,omitempty"`
}

// K8sNamespace is the scope of a namespace of a cluster: the groups (by name) and the short names of its Services;
// the kind of the entry (services, routes, controller) and its names directly in the zone (the gate k8s/names).
type K8sNamespace struct {
	Groups     []string `yaml:"groups,omitempty"`
	ShortNames []string `yaml:"shortNames,omitempty"`
	Kind       string   `yaml:"kind,omitempty"`
	ZoneNames  []string `yaml:"zoneNames,omitempty"`
	Wildcards  []string `yaml:"wildcards,omitempty"` // the parents of the wildcard names (the gate dns/wildcard)
	// Identity: the Services (names or patterns) whose backends get the identity of the caller (the gate k8s/identity).
	Identity []string `yaml:"identity,omitempty"`
	// IdentityStrict: the Services (names or patterns) that get the identity only from the table of the callers (needs
	// identity; the gate services/identity-cert).
	IdentityStrict []string `yaml:"identityStrict,omitempty"`
}

// UsesNames reports whether the cluster has a key of the Kubernetes names in the canonical form: the document needs
// the gate k8s/names (an older node does not know the key).
func (k K8sCluster) UsesNames() bool {
	if k.GatewayAPI != "" || k.MaxNames != 0 || len(k.FreeLabels) > 0 {
		return true
	}
	for _, ns := range k.Namespaces {
		if ns.Kind != "" || len(ns.ZoneNames) > 0 || len(ns.Wildcards) > 0 {
			return true
		}
	}
	return false
}

// UsesIdentityStrict reports whether the document has the key identityStrict (a service, an offer, a workload class
// or a namespace entry): the document needs the gate services/identity-cert (an older node does not know the key).
func (d *Document) UsesIdentityStrict() bool {
	for _, k := range d.K8sClusters {
		for _, ns := range k.Namespaces {
			if len(ns.IdentityStrict) > 0 {
				return true
			}
		}
	}
	for _, w := range d.Workloads {
		if w.IdentityStrict {
			return true
		}
	}
	if d.Services == nil {
		return false
	}
	for _, s := range d.Services.Services {
		if s.IdentityStrict {
			return true
		}
	}
	for _, o := range d.Services.Offers {
		if o.IdentityStrict {
			return true
		}
	}
	return false
}

// WorkloadClass is a workload class of dark services (PutWorkloadClass, plan 73 §12): the profile by name, and the
// cluster of the Kubernetes binding by name. The defaults are left out.
type WorkloadClass struct {
	Profile       string   `yaml:"profile"` // it does not change
	MaxInstances  uint32   `yaml:"maxInstances,omitempty"`
	TokenLifetime Duration `yaml:"tokenLifetime,omitempty"`
	Identity      bool     `yaml:"identity,omitempty"`
	// IdentityStrict: the instances get the identity only from the table of the callers (needs identity).
	IdentityStrict bool         `yaml:"identityStrict,omitempty"`
	Kubernetes     *WorkloadK8s `yaml:"kubernetes,omitempty"`
}

// WorkloadK8s is the binding of a class to a Kubernetes ServiceAccount (all fields are necessary).
type WorkloadK8s struct {
	Cluster           string `yaml:"cluster"`
	Namespace         string `yaml:"namespace"`
	ServiceAccount    string `yaml:"serviceAccount"`
	ServiceAccountUID string `yaml:"serviceAccountUid"`
}

// The defaults of a class (as magrathea admin workload class put).
const (
	DefaultWorkloadInstances     = 10
	DefaultWorkloadTokenLifetime = Duration(24 * 3600_000)
)

// The defaults of a cluster (as magrathea admin k8s cluster put): the canonical form leaves them out.
const (
	DefaultK8sOperator       = "magrathea-system/magrathea-operator"
	DefaultK8sProxyNamespace = "magrathea-system"
	DefaultK8sNameTemplate   = "{svc}.{ns}"
	DefaultK8sMaxServices    = 100
	DefaultK8sPublish        = "auto"
	DefaultK8sProxyKeys      = "memory"
	DefaultK8sGatewayAPI     = "off"
	DefaultK8sMaxNames       = 500
	DefaultK8sNamespaceKind  = "services"
)

// WireGuard are the WireGuard bridges of the network (plan 58): the ranges, the gate, the bridges and the offers. The
// peers are not in the document (each one has a key of a client and an owner).
type WireGuard struct {
	Ranges       *WireGuardRanges           `yaml:"ranges,omitempty"`       // none: no ranges
	MaxLifetime  Duration                   `yaml:"maxLifetime,omitempty"`  // the gate; 0s: off
	PeersPerUser *int32                     `yaml:"peersPerUser,omitempty"` // default DefaultWireGuardPeersPerUser
	Bridges      map[string]WireGuardBridge `yaml:"bridges,omitempty"`
	Offers       []WireGuardOffer           `yaml:"offers,omitempty"`
}

// WireGuardRanges are the WireGuard ranges of the network (SetWireGuardRanges).
type WireGuardRanges struct {
	IPv4 string `yaml:"ipv4,omitempty"`
	IPv6 string `yaml:"ipv6,omitempty"`
}

// WireGuardBridge is a bridge on a device or on a server node (exactly one of them).
type WireGuardBridge struct {
	Device     string `yaml:"device,omitempty"`
	Node       string `yaml:"node,omitempty"`
	Endpoint   string `yaml:"endpoint"`
	DNSForward bool   `yaml:"dnsForward,omitempty"`
}

// WireGuardOffer is the offer of a profile or a group (exactly one of them): the bridges by name.
type WireGuardOffer struct {
	Profile  string   `yaml:"profile,omitempty"`
	Group    string   `yaml:"group,omitempty"`
	Bridges  []string `yaml:"bridges"`
	Groups   string   `yaml:"groups,omitempty"`   // none (default) or inherit
	Approval string   `yaml:"approval,omitempty"` // admin (default) or none
}

// The defaults of the WireGuard type: the canonical form leaves them out.
const (
	DefaultWireGuardPeersPerUser = 3
	DefaultWireGuardGroups       = "none"
	DefaultWireGuardApproval     = "admin"
)

// Services are the services of devices (plan 61): the gate, the services that an admin defines and the offers. The
// services that devices publish are not in the document; a document does not change or remove them.
type Services struct {
	Gate     string             `yaml:"gate,omitempty"` // off (default), profiles or all
	Services map[string]Service `yaml:"services,omitempty"`
	Offers   []ServiceOffer     `yaml:"offers,omitempty"`
}

// Service is a service that an admin defines: its hosts (devices of a profile, by name), its TCP ports, its groups
// and its names directly in the zone. The name of a service does not change.
type Service struct {
	Hosts     []string `yaml:"hosts"`
	Ports     []uint32 `yaml:"ports"`
	Groups    []string `yaml:"groups,omitempty"`
	ZoneNames []string `yaml:"zoneNames,omitempty"`
	// Identity: the backends get the identity of the caller (a backend unix:<path> or signed:<address> of the host).
	Identity bool `yaml:"identity,omitempty"`
	// IdentityStrict: the identity only from the table of the callers, also where the host can read it from the
	// certificate of the caller (needs identity).
	IdentityStrict bool `yaml:"identityStrict,omitempty"`
}

// ServiceOffer is the offer of a profile or a group (exactly one of them): the right of its devices to publish
// services.
type ServiceOffer struct {
	Profile   string   `yaml:"profile,omitempty"`
	Group     string   `yaml:"group,omitempty"`
	Groups    []string `yaml:"groups,omitempty"` // the groups that a service can have
	Own       bool     `yaml:"own,omitempty"`    // the audience: the other devices of the same user (only a group)
	Max       uint32   `yaml:"max"`              // the most services of one device, 1 to 100
	Lifetime  Duration `yaml:"lifetime,omitempty"`
	Approval  string   `yaml:"approval,omitempty"` // admin (default) or none
	ZoneNames []string `yaml:"zoneNames,omitempty"`
	// Identity: the backends of the services get the identity of the caller; the host learns the logins and devices
	// of each source that the policy admits to the groups (also after a later change of the policy).
	Identity bool `yaml:"identity,omitempty"`
	// IdentityStrict: the services of the offer get the identity only from the table of the callers (needs identity
	// or own).
	IdentityStrict bool `yaml:"identityStrict,omitempty"`
}

// The defaults of the services type: the canonical form leaves them out.
const (
	DefaultServicesGate    = "off"
	DefaultServiceApproval = "admin"
)

// Has reports whether the document has the object type t.
func (d *Document) Has(t string) bool {
	switch t {
	case TypePolicy:
		return d.Policy != nil
	case TypeGroups:
		return d.Groups != nil
	case TypeMemberships:
		return d.Memberships != nil
	case TypeProfiles:
		return d.Profiles != nil
	case TypeDNS:
		return d.DNS != nil
	case TypeRoutes:
		return d.Routes != nil
	case TypeExits:
		return d.Exits != nil
	case TypeSettings:
		return d.Settings != nil
	case TypeNodes:
		return d.Nodes != nil
	case TypeIdps:
		return d.Idps != nil
	case TypeIdentityRules:
		return d.IdentityRules != nil
	case TypeOptions:
		return d.Options != nil
	case TypeK8sClusters:
		return d.K8sClusters != nil
	case TypeWireGuard:
		return d.WireGuard != nil
	case TypeServices:
		return d.Services != nil
	case TypeWorkloads:
		return d.Workloads != nil
	}
	return false
}

// Section is a document with only the object type t of d (the record of the drift, plan 43 §5.2).
func Section(d *Document, t string) *Document {
	s := &Document{Version: d.Version, Network: d.Network}
	switch t {
	case TypePolicy:
		s.Policy = d.Policy
	case TypeGroups:
		s.Groups = d.Groups
	case TypeMemberships:
		s.Memberships = d.Memberships
	case TypeProfiles:
		s.Profiles = d.Profiles
	case TypeDNS:
		s.DNS = d.DNS
	case TypeRoutes:
		s.Routes = d.Routes
	case TypeExits:
		s.Exits = d.Exits
	case TypeSettings:
		s.Settings = d.Settings
	case TypeNodes:
		s.Nodes = d.Nodes
	case TypeIdps:
		s.Idps = d.Idps
	case TypeIdentityRules:
		s.IdentityRules = d.IdentityRules
	case TypeOptions:
		s.Options = d.Options
	case TypeK8sClusters:
		s.K8sClusters = d.K8sClusters
	case TypeWireGuard:
		s.WireGuard = d.WireGuard
	case TypeServices:
		s.Services = d.Services
	case TypeWorkloads:
		s.Workloads = d.Workloads
	}
	return s
}
