package admin

// The names in the operations of a change set (release 0.28; a report of the owner, 2026-12-02): the operations have
// IDs (grp_…, dev_…), and a review of an MCP proposal showed only them. OpText shows "name (ID)" for each ID that
// the network knows.

import (
	"context"
	"regexp"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// Names are the names of the IDs of a network: users (login), groups, devices and server nodes, profiles, routes, exit
// nodes, IdPs, WireGuard bridges and peers, the services of devices with their identities ("<name> on <hosts>"), the
// Kubernetes clusters, the workload classes with their tokens ("a token of <class>"; S-632), and the gatekeepers.
type Names map[string]string

// idRE is an ID in the JSON text of an operation (internal/ids: a prefix, "_", a ULID).
var idRE = regexp.MustCompile(`"((?:usr|grp|dev|nod|prf|rte|exn|idp|tok|dns|wgb|wgp|dsv|dsi|k8c|wlc|wlt|gtk)_[0-9A-Z]{20,32})"`)

// OpText is the operation as JSON, with "name (ID)" for each known ID.
func OpText(op *raftv1.Operation, names Names) string {
	b, err := protojson.Marshal(op)
	if err != nil {
		return err.Error()
	}
	return names.replace(string(b))
}

// OpTextIndent is OpText with indentation (the CLI).
func OpTextIndent(op *raftv1.Operation, names Names) string {
	return names.replace(protojson.Format(op))
}

func (n Names) replace(text string) string {
	if len(n) == 0 {
		return text
	}
	return idRE.ReplaceAllStringFunc(text, func(m string) string {
		id := m[1 : len(m)-1]
		if name, ok := n[id]; ok && name != "" {
			return `"` + name + " (" + id + `)"`
		}
		return m
	})
}

// Names reads the names of the network for OpText. A list that the roles of the user can not read is left out (the
// IDs stay).
func (c *Client) Names(ctx context.Context) Names {
	n := Names{}
	if us, err := c.Users(ctx); err == nil {
		for _, u := range us {
			n[u.GetId()] = u.GetLogin()
		}
	}
	if gs, err := c.Groups(ctx); err == nil {
		for _, g := range gs {
			n[g.GetId()] = g.GetName()
		}
	}
	if hs, err := c.Hosts(ctx); err == nil {
		for _, h := range hs {
			n[h.GetId()] = h.GetName()
		}
	}
	if ps, err := c.Profiles(ctx); err == nil {
		for _, p := range ps {
			n[p.GetId()] = p.GetName()
		}
	}
	if rs, err := c.Routes(ctx); err == nil {
		for _, r := range rs {
			n[r.GetId()] = r.GetName()
		}
	}
	if wg, err := c.WireGuard(ctx); err == nil {
		for _, b := range wg.GetBridges() {
			n[b.GetId()] = b.GetName()
		}
		for _, p := range wg.GetPeers() {
			n[p.GetId()] = p.GetName()
		}
	}
	if l, err := c.DeviceServices(ctx, true); err == nil {
		n.addServices(l)
	}
	if l, err := c.K8sClusters(ctx); err == nil {
		n.AddK8sClusters(l)
	}
	if l, err := c.WorkloadClasses(ctx); err == nil {
		n.AddWorkloads(l)
	}
	if l, err := c.Gatekeepers(ctx); err == nil {
		n.AddGatekeepers(l)
	}
	return n
}

// AddGatekeepers adds the names of the gatekeepers (plan 79).
func (n Names) AddGatekeepers(l *apiv1.ListGatekeepersResponse) {
	for _, g := range l.GetGatekeepers() {
		n[g.GetId()] = g.GetName()
	}
}

// AddK8sClusters adds the names of the Kubernetes clusters (S-632).
func (n Names) AddK8sClusters(l *apiv1.ListK8SClustersResponse) {
	for _, k := range l.GetClusters() {
		n[k.GetCluster().GetId()] = k.GetCluster().GetName()
	}
}

// AddWorkloads adds the names of the workload classes and their open tokens as "a token of <class>" (S-632).
func (n Names) AddWorkloads(l *apiv1.ListWorkloadClassesResponse) {
	for _, w := range l.GetClasses() {
		name := w.GetClass().GetName()
		n[w.GetClass().GetId()] = name
		for _, t := range w.GetTokens() {
			n[t.GetId()] = "a token of " + name
		}
	}
}

// addServices adds the services of devices as "<service> on <host>, …" and each identity as "<name> on <host>"
// (S-447: the review of ApproveService and RemoveService names the service and its hosts).
func (n Names) addServices(l *apiv1.ListDeviceServicesResponse) {
	for _, s := range l.GetServices() {
		var hosts []string
		for _, i := range s.GetIdentities() {
			hosts = append(hosts, i.GetHostName())
			n[i.GetId()] = i.GetName() + " on " + i.GetHostName()
		}
		name := s.GetName()
		if len(hosts) > 0 {
			name += " on " + strings.Join(hosts, ", ")
		}
		n[s.GetId()] = name
	}
}
