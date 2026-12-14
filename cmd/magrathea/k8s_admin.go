//go:build !magrathea_agent

package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/proto"
)

// k8sClusterAdmin is admin k8s cluster list|show|put|remove (release 0.47, plan 56 §4).
func k8sClusterAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var (
			name, issuer, jwksFile, audience, operator, proxyNS, profile, template, publish, keys *string
			maxServices                                                                           *uint
			namespaces, zoneNames                                                                 listFlag
			noNamespaces, noZoneNames                                                             *bool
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
			fs.Var(&namespaces, "namespace", "the scope: `<namespace>[:<group>,…[:<short name>,…]]`, a namespace or *, its groups "+
				"and short names (patterns with *); repeat it; it replaces the list")
			noNamespaces = fs.Bool("no-namespaces", false, "remove all namespaces of the scope")
			fs.Var(&zoneNames, "zone-name", "a `name` or pattern directly in the zone that the cluster can use without an "+
				"approval; repeat it; it replaces the list")
			noZoneNames = fs.Bool("no-zone-names", false, "remove all zone names")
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
					return appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.RemoveK8SCluster{ClusterId: k.GetCluster().GetId()})))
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
			k, l, err := c.K8sCluster(ctx, *name)
			if err != nil {
				return err
			}
			var o *raftv1.PutK8SCluster
			if k != nil {
				o = proto.CloneOf(k.GetCluster())
			} else {
				id, err := admin.NewK8sClusterID()
				if err != nil {
					return err
				}
				o = &raftv1.PutK8SCluster{Id: id, Name: *name, Audience: "magrathea:" + l.GetNetworkId(),
					Operator: "magrathea-system/magrathea-operator", ProxyNamespace: "magrathea-system",
					NameTemplate: "{svc}.{ns}", MaxServices: 100, Publish: "auto", ProxyKeys: "memory"}
				if *issuer == "" || *jwksFile == "" || *profile == "" {
					return errors.New("a new cluster needs -issuer, -jwks-file and -profile")
				}
			}
			set := func(dst *string, v string) {
				if v != "" {
					*dst = v
				}
			}
			set(&o.Issuer, *issuer)
			set(&o.Audience, *audience)
			set(&o.Operator, *operator)
			set(&o.ProxyNamespace, *proxyNS)
			set(&o.NameTemplate, *template)
			set(&o.Publish, *publish)
			set(&o.ProxyKeys, *keys)
			if *maxServices != 0 {
				o.MaxServices = uint32(*maxServices)
			}
			if *jwksFile != "" {
				if o.Jwks, err = os.ReadFile(*jwksFile); err != nil {
					return err
				}
			}
			if *profile != "" {
				p, err := c.Profile(ctx, *profile)
				if err != nil {
					return err
				}
				if p == nil {
					return fmt.Errorf("no profile %s", *profile)
				}
				o.ProfileId = p.GetId()
			}
			if *noNamespaces || len(namespaces) > 0 {
				var specs []admin.K8sNamespaceSpec
				for _, n := range namespaces {
					s, err := admin.ParseK8sNamespace(n)
					if err != nil {
						return fmt.Errorf("-namespace %w", err)
					}
					specs = append(specs, s)
				}
				if o.Namespaces, err = c.K8sNamespaces(ctx, specs); err != nil {
					return err
				}
			}
			if *noZoneNames || len(zoneNames) > 0 {
				o.ZoneNames = slices.Compact(slices.Sorted(slices.Values(zoneNames)))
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
	fmt.Fprintln(out, "Namespaces:")
	if len(c.GetNamespaces()) == 0 {
		fmt.Fprintln(out, "  - (none: the cluster can publish no Service)")
	}
	for _, n := range c.GetNamespaces() {
		var gs []string
		for _, id := range n.GetGroupIds() {
			gs = append(gs, groups[id])
		}
		fmt.Fprintf(out, "  %-14s groups %s, short names %s\n", n.GetNamespace(), dashJoin(gs), dashJoin(n.GetShortNames()))
	}
	switch {
	case k.GetReportMs() == 0:
		fmt.Fprintln(out, "Key report:       none on this node (the operator reports each hour)")
	case len(k.GetUnpinnedKeyIds()) > 0:
		fmt.Fprintf(out, "Key report:       WARNING: the cluster has a signing key that is not pinned (%s, %s): put the new "+
			"JWKS with -jwks-file\n", strings.Join(k.GetUnpinnedKeyIds(), ", "), time.UnixMilli(k.GetReportMs()).Format(time.RFC3339))
	default:
		fmt.Fprintf(out, "Key report:       all keys are pinned (%s)\n", time.UnixMilli(k.GetReportMs()).Format(time.RFC3339))
	}
	if len(k.GetUnusedPinnedKeyIds()) > 0 && k.GetReportMs() != 0 {
		fmt.Fprintf(out, "                  pinned keys that the cluster does not use: %s\n",
			strings.Join(k.GetUnusedPinnedKeyIds(), ", "))
	}
	fmt.Fprintln(out, "\nThe values of the Helm chart magrathea-k8s (install it into the namespace "+c.GetProxyNamespace()+"):")
	fmt.Fprint(out, k8sChartValues(k, l))
}

// k8sChartValues returns the values of the chart for a cluster (YAML).
func k8sChartValues(k *apiv1.K8SClusterInfo, l *apiv1.ListK8SClustersResponse) string {
	var b strings.Builder
	q := func(s string) string { return fmt.Sprintf("%q", s) }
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
	fmt.Fprintf(&b, "proxyKeys: %s\n", c.GetProxyKeys())
	return b.String()
}

// k8sServiceAdmin is admin k8s service list|show|remove|approve (release 0.47, plan 56 §6).
func k8sServiceAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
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
						fmt.Fprintf(out, "%-10s %-30s waits: %s (approve: magrathea admin k8s service approve %s %s/%s)\n",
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
			k, _, err := c.K8sCluster(ctx, args[0])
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
			if verb == "approve" {
				for _, p := range k.GetPending() {
					if p.GetNamespace() == ns && p.GetService() == svc {
						return appliedTo(out)(c.Submit(ctx, admin.Op(p.GetRequest())))
					}
				}
				return fmt.Errorf("no waiting request of the Service %s in the cluster %s", args[1], args[0])
			}
			for _, p := range k.GetPublications() {
				pub := p.GetPublication()
				if pub.GetNamespace() != ns || pub.GetService() != svc {
					continue
				}
				if verb == "remove" {
					return appliedTo(out)(c.Submit(ctx, admin.Op(&raftv1.UnpublishService{PublicationId: pub.GetId()})))
				}
				k8sPublicationText(out, k, p)
				return nil
			}
			return fmt.Errorf("no publication of the Service %s in the cluster %s", args[1], args[0])
		}
	}
}

func k8sReasonText(r string) string {
	if r == "NamePending" {
		return "the name directly in the zone needs an approval"
	}
	return "the publication needs an approval"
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
	return fmt.Sprintf("%-10s %-30s %-15s %s (%s)", k.GetCluster().GetName(), pub.GetNamespace()+"/"+pub.GetService(),
		p.GetAddress4(), name, state)
}

// k8sPublicationText prints a publication.
func k8sPublicationText(out io.Writer, k *apiv1.K8SClusterInfo, p *apiv1.K8SPublication) {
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
	var ports []string
	for _, x := range pub.GetPorts() {
		ports = append(ports, fmt.Sprintf("%s/%d", x.GetProtocol(), x.GetPort()))
	}
	fmt.Fprintf(out, "Ports:            %s\n", dashJoin(ports))
	fmt.Fprintf(out, "Groups:           %s\n", dashJoin(pub.GetGroups()))
	seen := "never"
	if p.GetLastSeenMs() != 0 {
		seen = time.UnixMilli(p.GetLastSeenMs()).Format(time.RFC3339)
	}
	if admin.K8sPublicationStale(p, time.Now()) {
		seen += " (stale: remove it with magrathea admin k8s service remove when the Service is gone)"
	}
	fmt.Fprintf(out, "Last connected:   %s\n", seen)
}
