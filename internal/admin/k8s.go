package admin

import (
	"context"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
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
	return resp.Msg, nil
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
}

// ParseK8sNamespace parses <namespace>[:<group>,…[:<short name>,…]] (for example tools:db,web:gitlab*).
func ParseK8sNamespace(s string) (K8sNamespaceSpec, error) {
	parts := strings.Split(s, ":")
	if len(parts) > 3 || parts[0] == "" {
		return K8sNamespaceSpec{}, fmt.Errorf("%q: <namespace>[:<group>,…[:<short name>,…]]", s)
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
	n := K8sNamespaceSpec{Namespace: parts[0]}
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
		n := &raftv1.K8SNamespace{Namespace: s.Namespace, ShortNames: s.ShortNames}
		for _, g := range s.Groups {
			id, err := c.GroupID(ctx, g)
			if err != nil {
				return nil, err
			}
			n.GroupIds = append(n.GroupIds, id)
		}
		out = append(out, n)
	}
	return out, nil
}

// NewK8sClusterID returns the ID of a new cluster object.
func NewK8sClusterID() (string, error) { return ids.New(ids.K8sCluster, time.Now()) }
