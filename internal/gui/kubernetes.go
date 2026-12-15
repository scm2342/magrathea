package gui

// The page Kubernetes (release 0.47, plan 56 step e): the clusters with their scope, the key report and the values of
// the Helm chart, the published Services and the requests that wait (as magrathea admin k8s cluster and admin k8s
// service). Each form builds the operation of the CLI (internal/admin) and shows the review.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (s *Server) k8sRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /kubernetes", s.listPage("kubernetes", "Kubernetes"))
	mux.HandleFunc("POST /kubernetes", s.k8sClusterPut)
	mux.HandleFunc("POST /kubernetes/{name}/remove", s.k8sClusterRemove)
	mux.HandleFunc("POST /kubernetes/{name}/service/{action}", s.k8sService)
}

// k8sRows makes the rows of the page Kubernetes: each cluster, then its Services and its waiting requests.
func k8sRows(l *lists, v *listView) {
	v.Columns, v.Empty = []string{"Name", "Kind", "Details", "State"}, "No Kubernetes cluster. Add one with the form above;"+
		" then install the Helm chart magrathea-k8s with the values of the cluster."
	for _, p := range l.profiles {
		v.Profiles = append(v.Profiles, p.GetName())
	}
	group := map[string]string{}
	for _, g := range l.groups {
		group[g.GetId()] = g.GetName()
		v.Groups = append(v.Groups, g.GetName())
	}
	now := time.Now()
	for _, k := range l.k8s.GetClusters() {
		c := k.GetCluster()
		state := "active"
		row := listRow{ID: c.GetName(), Kind: "k8scluster", Details: details(c)}
		switch {
		case len(k.GetUnpinnedKeyIds()) > 0:
			state, row.Class = "warning: a signing key of the cluster is not pinned (put the new JWKS)", "warn"
		case k.GetReportMs() == 0:
			state = "active (no key report of the operator on this node yet)"
		}
		var scope []string
		for _, n := range c.GetNamespaces() {
			e := n.GetNamespace()
			var gs []string
			for _, id := range n.GetGroupIds() {
				gs = append(gs, group[id])
			}
			if len(gs) > 0 || len(n.GetShortNames()) > 0 {
				e += ":" + strings.Join(gs, ",")
			}
			if len(n.GetShortNames()) > 0 {
				e += ":" + strings.Join(n.GetShortNames(), ",")
			}
			scope = append(scope, e)
		}
		row.Cells = []string{c.GetName(), "cluster", fmt.Sprintf("profile %s, %d of %d Services, %d waiting, publish %s, keys %s",
			k.GetProfile(), len(k.GetPublications()), c.GetMaxServices(), len(k.GetPending()), c.GetPublish(),
			c.GetProxyKeys()), state}
		row.Fields = map[string]string{"name": c.GetName(), "issuer": c.GetIssuer(), "publish": c.GetPublish(),
			"keys": c.GetProxyKeys(), "max": strconv.Itoa(int(c.GetMaxServices())), "namespaces": strings.Join(scope, "\n"),
			"zone": strings.Join(c.GetZoneNames(), " "), "values": admin.K8sChartValues(k, l.k8s),
			"namespace": c.GetProxyNamespace()}
		v.Rows = append(v.Rows, row)
		for _, p := range k.GetPublications() {
			pub := p.GetPublication()
			st := "not enrolled"
			switch {
			case p.GetDeviceId() == "":
			case p.GetLastSeenMs() == 0:
				st = "active (enrolled, not seen yet)"
			case admin.K8sPublicationStale(p, now):
				st = "stale: not connected for 24 hours (unpublish it when the Service is gone)"
			default:
				st = "active (connected " + time.UnixMilli(p.GetLastSeenMs()).Local().Format(time.DateTime) + ")"
			}
			addr := dash(p.GetAddress4())
			if len(p.GetNames()) > 0 {
				addr += ", " + strings.Join(p.GetNames(), ", ")
			}
			r := listRow{ID: c.GetName(), Kind: "k8sservice", Cells: []string{pub.GetNamespace() + "/" + pub.GetService(),
				"Service of " + c.GetName(), addr, st}, Details: details(p), Value: pub.GetNamespace() + "/" + pub.GetService()}
			if strings.HasPrefix(st, "stale") {
				r.Class = "warn"
			}
			v.Rows = append(v.Rows, r)
		}
		for _, w := range k.GetPending() {
			what := "the publication needs an approval"
			if w.GetReason() == "NamePending" {
				what = "the name " + w.GetRequest().GetZoneName() + " directly in the zone needs an approval"
			}
			// S-343: the approval sends the hash of the shown request; a newer request of the operator is refused.
			hash := admin.K8sRequestHash(w.GetRequest())
			v.Rows = append(v.Rows, listRow{ID: c.GetName(), Kind: "k8swaiting", Class: "warn",
				Cells: []string{w.GetNamespace() + "/" + w.GetService(), "Service of " + c.GetName(),
					what + " (request " + hash + ")", "waiting"},
				Details: details(w), Value: w.GetNamespace() + "/" + w.GetService(), Waiting: true,
				Fields: map[string]string{"request": hash}})
		}
	}
}

// k8sClusterPut adds or changes a cluster (as magrathea admin k8s cluster put).
func (s *Server) k8sClusterPut(w http.ResponseWriter, r *http.Request) {
	const back = "/kubernetes"
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	spec := admin.K8sClusterSpec{Name: f("name"), Issuer: f("issuer"), JWKS: []byte(f("jwks")), Profile: f("profile"),
		Publish: f("publish"), ProxyKeys: f("keys"), Audience: f("audience"), Operator: f("operator"),
		ProxyNamespace: f("namespace"), NameTemplate: f("template"), Namespaces: strings.Fields(f("namespaces")),
		ZoneNames: fields(f("zone")), SetNamespaces: true, SetZoneNames: true}
	if m := f("max"); m != "" {
		n, err := strconv.ParseUint(m, 10, 32)
		if err != nil {
			fail(w, r, back, "The maximum number of Services is a number; nothing changed.")
			return
		}
		spec.MaxServices = uint32(n)
	}
	if spec.Name == "" {
		fail(w, r, back, "A cluster needs a name; nothing changed.")
		return
	}
	var list *apiv1.ListK8SClustersResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		list, err = s.b.K8sClusters(ctx)
		return err
	})
	if err != nil {
		fail(w, r, back, errText(err))
		return
	}
	title := "Add the Kubernetes cluster " + spec.Name
	for _, k := range list.GetClusters() {
		if k.GetCluster().GetName() == spec.Name {
			title = "Change the Kubernetes cluster " + spec.Name
		}
	}
	var put *raftv1.PutK8SCluster
	if err := s.do(r, func(ctx context.Context) (err error) { put, err = s.b.PutK8sClusterOp(ctx, spec); return err }); err != nil {
		fail(w, r, back, errText(err)+"; nothing changed.")
		return
	}
	s.change(w, r, back, title, "The cluster makes devices without a person (critical). Then install the Helm chart"+
		" magrathea-k8s with the values of the cluster (its row on this page).", admin.Op(put))
}

// k8sClusterRemove removes a cluster (as magrathea admin k8s cluster remove): it revokes the devices of its Services.
func (s *Server) k8sClusterRemove(w http.ResponseWriter, r *http.Request) {
	const back = "/kubernetes"
	name := r.PathValue("name")
	var op *raftv1.Operation
	if err := s.do(r, func(ctx context.Context) (err error) { op, err = s.b.K8sClusterRemoveOp(ctx, name); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	s.change(w, r, back, "Remove the Kubernetes cluster "+name, "It revokes the devices of all its Services.", op)
}

// k8sService approves a waiting request or unpublishes a Service (as magrathea admin k8s service approve|remove).
func (s *Server) k8sService(w http.ResponseWriter, r *http.Request) {
	const back = "/kubernetes"
	name, action, svc := r.PathValue("name"), r.PathValue("action"), strings.TrimSpace(r.PostFormValue("service"))
	request := strings.TrimSpace(r.PostFormValue("request"))
	if action != "approve" && action != "remove" {
		http.NotFound(w, r)
		return
	}
	var op *raftv1.Operation
	if err := s.do(r, func(ctx context.Context) (err error) {
		op, err = s.b.K8sServiceOp(ctx, name, svc, action == "approve", request)
		return err
	}); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	title, note := "Approve the request of the Service "+svc+" of the cluster "+name, ""
	if action == "remove" {
		title = "Unpublish the Service " + svc + " of the cluster " + name
		note = "It revokes the device of the Service. The operator publishes it again while the Service is in the cluster."
	}
	s.change(w, r, back, title, note, op)
}
