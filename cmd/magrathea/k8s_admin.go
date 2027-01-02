//go:build !magrathea_agent

package main

import (
	"cmp"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// listFlag is a flag that can be given more than once.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// k8sClusterAdmin is admin k8s cluster list|show|put|remove (release 0.47, plan 56 §4).
func k8sClusterAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var (
			name, issuer, jwksFile, audience, operator, proxyNS, profile, template, publish, keys, gatewayAPI *string
			maxServices, maxNames                                                                             *uint
			namespaces, zoneNames, freeLabels                                                                 listFlag
			noNamespaces, noZoneNames, noFreeLabels                                                           *bool
		)
		if verb == "put" {
			name = fs.String("name", "", "the cluster label: a DNS label, the subdomain of its names (does not change)")
			issuer = fs.String("issuer", "", "the iss of the ServiceAccount tokens (kubectl get --raw /.well-known/openid-configuration)")
			jwksFile = fs.String("jwks-file", "", "the public keys of the cluster from this `file` (kubectl get --raw /openid/v1/jwks)")
			audience = fs.String("audience", "", "the audience of the tokens; it starts with magrathea: (default magrathea:<network ID>)")
			operator = fs.String("operator", "", "the ServiceAccount of the operator, <namespace>/<name> (default magrathea-system/magrathea-operator)")
			proxyNS = fs.String("proxy-namespace", "", "the namespace of the operator and the proxies (default magrathea-system)")
			profile = fs.String("profile", "", "the profile of the proxy devices: strict outbound, no other devices (does not change)")
			template = fs.String("name-template", "", "the names below the cluster label: {svc}.{ns} (default), {ns}-{svc} or {svc}")
			publish = fs.String("publish", "", "auto (default): a publication in the scope applies at once; approval: each one waits for an admin")
			keys = fs.String("proxy-keys", "", "memory (default): the keys of a proxy only in its memory; secret: in a Secret of the cluster")
			maxServices = fs.Uint("max-services", 0, "the maximum number of publications (default 100, at most 1000)")
			fs.Var(&namespaces, "namespace", "one `entry` of the scope: "+admin.K8sNamespaceSyntax+"; a namespace or *, "+
				"its groups, short names (patterns with *), the kind of the entry, its names directly in the zone, the "+
				"parents of its wildcard names, and the Services (patterns with *) whose backends get the identity of "+
				"the caller (the cluster learns the logins and devices of the callers), and of them the Services with "+
				"identity: strict (only from the table of the callers; without the option, an entry keeps its value); "+
				"repeat it; it replaces the list")
			noNamespaces = fs.Bool("no-namespaces", false, "remove all namespaces of the scope")
			fs.Var(&zoneNames, "zone-name", "a `name` or pattern directly in the zone that the cluster can use without an "+
				"approval; repeat it; it replaces the list")
			noZoneNames = fs.Bool("no-zone-names", false, "remove all zone names")
			gatewayAPI = fs.String("gateway-api", "", "on: the cluster can publish the names of the routes of the Gateway API; off (default)")
			maxNames = fs.Uint("max-names", 0, "the maximum number of extra names of all Services (default 500, at most 10000)")
			fs.Var(&freeLabels, "free-label", "a `label` below the cluster label that the namespaces share by their short "+
				"names; repeat it; it replaces the list")
			noFreeLabels = fs.Bool("no-free-labels", false, "remove all free labels")
		}
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			args := fs.Args()
			switch verb {
			case "list":
				if len(args) != 0 {
					return errUsage
				}
				l, err := c.K8sClusters(ctx)
				if err != nil {
					return err
				}
				if len(l.GetClusters()) == 0 {
					fmt.Fprintln(out, "No Kubernetes cluster.")
				}
				for _, k := range l.GetClusters() {
					cl := k.GetCluster()
					warn := ""
					if len(k.GetUnpinnedKeyIds()) > 0 {
						warn = " (a signing key is not pinned)"
					}
					fmt.Fprintf(out, "%-16s profile %s, %d of %d Services, %d waiting, publish %s, keys %s%s\n",
						cl.GetName(), k.GetProfile(), len(k.GetPublications()), cl.GetMaxServices(), len(k.GetPending()),
						cl.GetPublish(), cl.GetProxyKeys(), warn)
				}
				return nil
			case "show", "remove":
				if len(args) != 1 {
					return errUsage
				}
				k, l, err := c.K8sCluster(ctx, args[0])
				if err != nil {
					return err
				}
				if k == nil {
					return fmt.Errorf("no Kubernetes cluster %s", args[0])
				}
				if verb == "remove" {
					op, err := c.K8sClusterRemoveOp(ctx, args[0])
					if err != nil {
						return err
					}
					return appliedTo(out)(c.Submit(ctx, op))
				}
				groups, err := groupNames(st)
				if err != nil {
					return err
				}
				k8sClusterText(out, k, l, groups)
				return nil
			}
			if len(args) != 0 || *name == "" {
				return errUsage
			}
			spec := admin.K8sClusterSpec{Name: *name, Issuer: *issuer, Audience: *audience, Operator: *operator,
				ProxyNamespace: *proxyNS, Profile: *profile, NameTemplate: *template, Publish: *publish, ProxyKeys: *keys,
				MaxServices: uint32(*maxServices), Namespaces: namespaces, ZoneNames: zoneNames,
				SetNamespaces: *noNamespaces, SetZoneNames: *noZoneNames, GatewayAPI: *gatewayAPI,
				MaxNames: uint32(*maxNames), FreeLabels: freeLabels, SetFreeLabels: *noFreeLabels}
			if *jwksFile != "" {
				var err error
				if spec.JWKS, err = os.ReadFile(*jwksFile); err != nil {
					return err
				}
			}
			o, err := c.PutK8sClusterOp(ctx, spec)
			if err != nil {
				return err
			}
			if err := appliedTo(out)(c.Submit(ctx, admin.Op(o))); err != nil {
				return err
			}
			fmt.Fprintf(out, "Install the operator with the values of: magrathea admin k8s cluster show %s\n", o.GetName())
			return nil
		}
	}
}

// groupNames returns the names of the groups by ID.
func groupNames(st *clientCtx) (map[string]string, error) {
	gs, err := st.c.Groups(st.ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, g := range gs {
		out[g.GetId()] = g.GetName()
	}
	return out, nil
}

// k8sClusterText prints a cluster, its key report, and the values of the Helm chart magrathea-k8s.
func k8sClusterText(out io.Writer, k *apiv1.K8SClusterInfo, l *apiv1.ListK8SClustersResponse, groups map[string]string) {
	c := k.GetCluster()
	fmt.Fprintf(out, "Cluster:          %s (%s)\n", c.GetName(), c.GetId())
	fmt.Fprintf(out, "Issuer:           %s\n", c.GetIssuer())
	fmt.Fprintf(out, "Audience:         %s\n", c.GetAudience())
	fmt.Fprintf(out, "Operator:         %s\n", c.GetOperator())
	fmt.Fprintf(out, "Proxy namespace:  %s\n", c.GetProxyNamespace())
	fmt.Fprintf(out, "Profile:          %s\n", k.GetProfile())
	fmt.Fprintf(out, "Name template:    %s\n", c.GetNameTemplate())
	fmt.Fprintf(out, "Publish:          %s\n", c.GetPublish())
	fmt.Fprintf(out, "Proxy keys:       %s\n", c.GetProxyKeys())
	fmt.Fprintf(out, "Services:         %d of at most %d (%d waiting)\n", len(k.GetPublications()), c.GetMaxServices(),
		len(k.GetPending()))
	fmt.Fprintf(out, "Zone names:       %s\n", dashJoin(c.GetZoneNames()))
	fmt.Fprintf(out, "Gateway API:      %s\n", cmp.Or(c.GetGatewayApi(), "off"))
	fmt.Fprintf(out, "Extra names:      %d of at most %d\n", admin.K8sExtraNames(k), cmp.Or(c.GetMaxNames(), 500))
	fmt.Fprintf(out, "Free labels:      %s\n", dashJoin(c.GetFreeLabels()))
	fmt.Fprintln(out, "Namespaces:")
	if len(c.GetNamespaces()) == 0 {
		fmt.Fprintln(out, "  - (none: the cluster can publish no Service)")
	}
	for _, n := range c.GetNamespaces() {
		var gs []string
		for _, id := range n.GetGroupIds() {
			gs = append(gs, groups[id])
		}
		extra := ""
		if k := n.GetKind(); k != "" && k != "services" {
			extra += ", kind " + k
		}
		if len(n.GetZoneNames()) > 0 {
			extra += ", zone names " + strings.Join(n.GetZoneNames(), ", ")
		}
		if len(n.GetWildcards()) > 0 {
			extra += ", wildcards below " + strings.Join(n.GetWildcards(), ", ")
		}
		if len(n.GetIdentity()) > 0 {
			extra += ", identity of the caller for " + strings.Join(n.GetIdentity(), ", ")
		}
		fmt.Fprintf(out, "  %-14s groups %s, short names %s%s\n", n.GetNamespace(), dashJoin(gs), dashJoin(n.GetShortNames()),
			extra)
	}
	switch {
	case k.GetReportMs() == 0:
		fmt.Fprintln(out, "Key report:       none on this node (the operator reports each hour)")
	case len(k.GetUnpinnedKeyIds()) > 0:
		fmt.Fprintf(out, "Key report:       WARNING: the cluster has a signing key that is not pinned (%s, %s): put the new "+
			"JWKS with -jwks-file\n", textsafe.Clean(strings.Join(k.GetUnpinnedKeyIds(), ", ")), // S-353
			time.UnixMilli(k.GetReportMs()).Format(time.RFC3339))
	default:
		fmt.Fprintf(out, "Key report:       all keys are pinned (%s)\n", time.UnixMilli(k.GetReportMs()).Format(time.RFC3339))
	}
	if len(k.GetUnusedPinnedKeyIds()) > 0 && k.GetReportMs() != 0 {
		fmt.Fprintf(out, "                  pinned keys that the cluster does not use: %s\n",
			textsafe.Clean(strings.Join(k.GetUnusedPinnedKeyIds(), ", ")))
	}
	fmt.Fprintln(out, "\nThe values of the Helm chart magrathea-k8s (install it into the namespace "+c.GetProxyNamespace()+"):")
	fmt.Fprint(out, admin.K8sChartValues(k, l))
}

// k8sServiceAdmin is admin k8s service list|show|remove|approve (release 0.47, plan 56 §6).
func k8sServiceAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var request *string
		if verb == "approve" {
			request = fs.String("request", "", "the `hash` of the waiting request that you checked (admin k8s service show)")
		}
		return func() error {
			ctx, c, out := st.ctx, st.c, x.stdout
			args := fs.Args()
			if verb == "list" {
				if len(args) > 1 {
					return errUsage
				}
				l, err := c.K8sClusters(ctx)
				if err != nil {
					return err
				}
				n := 0
				for _, k := range l.GetClusters() {
					if len(args) == 1 && k.GetCluster().GetName() != args[0] {
						continue
					}
					for _, p := range k.GetPublications() {
						n++
						fmt.Fprintln(out, k8sPublicationLine(k, p))
					}
					for _, p := range k.GetPending() {
						n++
						fmt.Fprintf(out, "%-10s %-30s waits: %s (check it: magrathea admin k8s service show %s %s/%s)\n",
							k.GetCluster().GetName(), p.GetNamespace()+"/"+p.GetService(), k8sReasonText(p.GetReason()),
							k.GetCluster().GetName(), p.GetNamespace(), p.GetService())
					}
				}
				if n == 0 {
					fmt.Fprintln(out, "No published Kubernetes Service.")
				}
				return nil
			}
			if len(args) != 2 {
				return errUsage
			}
			if verb == "approve" {
				if err := k8sApproveRequest(*request, args); err != nil {
					return err
				}
			}
			k, l, err := c.K8sCluster(ctx, args[0])
			if err != nil {
				return err
			}
			if k == nil {
				return fmt.Errorf("no Kubernetes cluster %s", args[0])
			}
			ns, svc, ok := strings.Cut(args[1], "/")
			if !ok {
				return errUsage
			}
			if verb == "approve" || verb == "remove" {
				var hash string
				if request != nil {
					hash = *request
				}
				op, err := c.K8sServiceOp(ctx, args[0], args[1], verb == "approve", hash)
				if err != nil {
					return err
				}
				return appliedTo(out)(c.Submit(ctx, op))
			}
			found := false
			for _, p := range k.GetPublications() {
				pub := p.GetPublication()
				if pub.GetNamespace() != ns || pub.GetService() != svc {
					continue
				}
				k8sPublicationText(out, k, p, l.GetFingerprint())
				found = true
			}
			for _, p := range k.GetPending() {
				if p.GetNamespace() != ns || p.GetService() != svc {
					continue
				}
				if found {
					fmt.Fprintln(out)
				}
				k8sPendingText(out, k, p)
				found = true
			}
			if !found {
				return fmt.Errorf("no publication or waiting request of the Service %s in the cluster %s", args[1], args[0])
			}
			return nil
		}
	}
}

func k8sReasonText(r string) string {
	if r == "NamePending" {
		return "a name outside the scope of the namespace needs an approval"
	}
	return "the publication needs an approval"
}

// k8sApproveRequest refuses an approval without the hash of the checked request (S-343).
func k8sApproveRequest(request string, args []string) error {
	if request == "" {
		return fmt.Errorf("approve needs -request <hash>: check the waiting request with magrathea admin k8s service "+
			"show %s", strings.Join(args, " "))
	}
	return nil
}

// k8sPendingText is the waiting request of a Service in admin k8s service show, with its hash and the command of the
// approval (S-343).
func k8sPendingText(out io.Writer, k *apiv1.K8SClusterInfo, p *apiv1.K8SPendingRequest) {
	r := p.GetRequest()
	hash := admin.K8sRequestHash(r)
	fmt.Fprintf(out, "Waiting request:  %s (request %s)\n", k8sReasonText(p.GetReason()), hash)
	fmt.Fprintf(out, "  Service:        %s/%s (UID %s) in the cluster %s\n", r.GetNamespace(), r.GetService(),
		r.GetServiceUid(), k.GetCluster().GetName())
	fmt.Fprintf(out, "  Publication:    %s\n", r.GetId())
	fmt.Fprintf(out, "  Proxy:          %s/%s (UID %s)\n", k.GetCluster().GetProxyNamespace(), r.GetServiceAccount(),
		r.GetServiceAccountUid())
	var ports []string
	for _, x := range r.GetPorts() {
		ports = append(ports, fmt.Sprintf("%s/%d", x.GetProtocol(), x.GetPort()))
	}
	fmt.Fprintf(out, "  Ports:          %s\n", dashJoin(ports))
	fmt.Fprintf(out, "  Groups:         %s\n", dashJoin(r.GetGroups()))
	fmt.Fprintf(out, "  Short name:     %s\n", cmp.Or(r.GetShortName(), "-"))
	fmt.Fprintf(out, "  Name in zone:   %s\n", cmp.Or(r.GetZoneName(), "-"))
	if len(r.GetNames()) > 0 {
		fmt.Fprintf(out, "  Extra names:    (from the source namespace %s)\n", cmp.Or(p.GetSourceNamespace(), r.GetNamespace()))
		for _, n := range r.GetNames() {
			fmt.Fprintf(out, "    %s (%s)\n", textsafe.Clean(n.GetName()), admin.K8sNameSource(n))
		}
	}
	fmt.Fprintf(out, "Approve it:       magrathea admin k8s service approve -request %s %s %s/%s\n", hash,
		k.GetCluster().GetName(), r.GetNamespace(), r.GetService())
}

// k8sPublicationLine is one line of admin k8s service list.
func k8sPublicationLine(k *apiv1.K8SClusterInfo, p *apiv1.K8SPublication) string {
	pub := p.GetPublication()
	state := "not enrolled"
	switch {
	case p.GetDeviceId() == "":
	case p.GetLastSeenMs() == 0:
		state = "enrolled, not seen yet"
	case admin.K8sPublicationStale(p, time.Now()):
		state = "stale (not connected for 24 hours)"
	default:
		state = "connected " + time.UnixMilli(p.GetLastSeenMs()).Format(time.RFC3339)
	}
	name := ""
	if len(p.GetNames()) > 0 {
		name = p.GetNames()[0]
	}
	// Plan 59 §4: the wildcards (also of a stale publication: they keep their subtree until an admin removes them).
	var wild []string
	for _, r := range p.GetNameResults() {
		if n := r.GetName().GetName(); strings.HasPrefix(n, "*.") && r.GetResult() == "applied" {
			wild = append(wild, n)
		}
	}
	if len(wild) > 0 {
		state += "; wildcards " + strings.Join(wild, ", ")
	}
	return fmt.Sprintf("%-10s %-30s %-15s %s (%s)", k.GetCluster().GetName(), pub.GetNamespace()+"/"+pub.GetService(),
		p.GetAddress4(), name, state)
}

// k8sPublicationText prints a publication. fingerprint is the network fingerprint that the agent of this device
// checked (nil without the agent socket).
func k8sPublicationText(out io.Writer, k *apiv1.K8SClusterInfo, p *apiv1.K8SPublication, fingerprint []byte) {
	pub := p.GetPublication()
	fmt.Fprintf(out, "Service:          %s/%s (UID %s) in the cluster %s\n", pub.GetNamespace(), pub.GetService(),
		pub.GetServiceUid(), k.GetCluster().GetName())
	fmt.Fprintf(out, "Publication:      %s\n", pub.GetId())
	fmt.Fprintf(out, "Proxy:            %s/%s (UID %s)\n", k.GetCluster().GetProxyNamespace(), pub.GetServiceAccount(),
		pub.GetServiceAccountUid())
	dev := p.GetDeviceId()
	if dev == "" {
		dev = "- (the proxy has not enrolled)"
	}
	fmt.Fprintf(out, "Device:           %s\n", dev)
	fmt.Fprintf(out, "Addresses:        %s, %s\n", p.GetAddress4(), p.GetAddress6())
	fmt.Fprintf(out, "Names:            %s\n", dashJoin(p.GetNames()))
	if len(p.GetNameResults()) > 0 {
		fmt.Fprintln(out, "Extra names:")
		for _, r := range p.GetNameResults() {
			fmt.Fprintf(out, "  %s\n", admin.K8sNameResultText(r))
		}
	}
	var ports []string
	for _, x := range pub.GetPorts() {
		ports = append(ports, fmt.Sprintf("%s/%d", x.GetProtocol(), x.GetPort()))
	}
	fmt.Fprintf(out, "Ports:            %s\n", dashJoin(ports))
	fmt.Fprintf(out, "Groups:           %s\n", dashJoin(pub.GetGroups()))
	if id := admin.IdentityText(admin.IdentityKindK8s, admin.K8sIdentityStatus(p)); id != "" { // plans 66, 77
		fmt.Fprintf(out, "Identity:         %s\n", id)
	}
	if st := p.GetIdentity(); st == "active" || st == "waits" { // plan 66 §6
		k8sSidecarBlock(out, Version, pub, k.GetCluster().GetName(), fingerprint)
	}
	seen := "never"
	if p.GetLastSeenMs() != 0 {
		seen = time.UnixMilli(p.GetLastSeenMs()).Format(time.RFC3339)
	}
	if admin.K8sPublicationStale(p, time.Now()) {
		seen += " (stale: remove it with magrathea admin k8s service remove when the Service is gone)"
	}
	fmt.Fprintf(out, "Last connected:   %s\n", seen)
}
