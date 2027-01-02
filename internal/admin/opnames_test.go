package admin

import (
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestOpText (release 0.28): the IDs of an operation show with their names; an unknown ID stays.
func TestOpText(t *testing.T) {
	grp, dev := "grp_01M8T0K3R4Q5W6E7R8T9Y0U1I2", "dev_01M8T0K3R4Q5W6E7R8T9Y0U1I3"
	op := Op(&raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: []string{grp, "grp_01M8T0K3R4Q5W6E7R8T9Y0U1XX"}})
	got := OpText(op, Names{grp: "kiosks", dev: "laptop"})
	for _, want := range []string{`"laptop (` + dev + `)"`, `"kiosks (` + grp + `)"`, `"grp_01M8T0K3R4Q5W6E7R8T9Y0U1XX"`} {
		if !strings.Contains(got, want) {
			t.Errorf("OpText without %s:\n%s", want, got)
		}
	}
	if OpText(op, nil) == got {
		t.Error("no names: the text must be the plain JSON")
	}
}

// TestOpTextWireGuard (plan 58): the IDs of the bridges and of the peers show with their names.
func TestOpTextWireGuard(t *testing.T) {
	wgb, wgp := "wgb_01M8T0K3R4Q5W6E7R8T9Y0U1I2", "wgp_01M8T0K3R4Q5W6E7R8T9Y0U1I3"
	got := OpText(Op(&raftv1.RevokeWireGuardPeer{Id: wgp}), Names{wgp: "phone"}) +
		OpText(Op(&raftv1.RekeyWireGuardBridge{Id: wgb}), Names{wgb: "home"})
	for _, want := range []string{`"phone (` + wgp + `)"`, `"home (` + wgb + `)"`} {
		if !strings.Contains(got, want) {
			t.Errorf("OpText without %s:\n%s", want, got)
		}
	}
}

// TestOpTextServices (S-447): the IDs of the services of devices and of their identities show with the name of the
// service and its hosts, so that the review of ApproveService and RemoveService names the service.
func TestOpTextServices(t *testing.T) {
	dsv, dsi, dsi2 := "dsv_01M8T0K3R4Q5W6E7R8T9Y0U1I2", "dsi_01M8T0K3R4Q5W6E7R8T9Y0U1I3", "dsi_01M8T0K3R4Q5W6E7R8T9Y0U1I4"
	n := Names{}
	n.addServices(&apiv1.ListDeviceServicesResponse{Services: []*apiv1.DeviceServiceInfo{{Id: dsv, Name: "wiki",
		Identities: []*apiv1.ServiceIdentityInfo{{Id: dsi, HostName: "alice-laptop", Name: "wiki.alice-laptop"},
			{Id: dsi2, HostName: "web2", Name: "wiki.web2"}}}}})
	got := OpText(Op(&raftv1.ApproveService{Id: dsv, Ports: []uint32{443}}), n) +
		OpText(Op(&raftv1.RemoveService{Id: dsv}), n) + OpText(Op(&raftv1.ApproveService{Id: dsi}), n)
	if svc := `"wiki on alice-laptop, web2 (` + dsv + `)"`; strings.Count(got, svc) != 2 {
		t.Errorf("OpText of ApproveService and RemoveService without %s:\n%s", svc, got)
	}
	if id := `"wiki.alice-laptop on alice-laptop (` + dsi + `)"`; !strings.Contains(got, id) {
		t.Errorf("OpText without %s:\n%s", id, got)
	}
}

// TestOpTextWorkload (S-632): the IDs of the workload classes, their tokens and the Kubernetes clusters show with
// their names, so that the review of a class names it.
func TestOpTextWorkload(t *testing.T) {
	wlc, wlt, k8c := "wlc_01M8T0K3R4Q5W6E7R8T9Y0U1I2", "wlt_01M8T0K3R4Q5W6E7R8T9Y0U1I3", "k8c_01M8T0K3R4Q5W6E7R8T9Y0U1I4"
	n := Names{}
	n.AddWorkloads(&apiv1.ListWorkloadClassesResponse{Classes: []*apiv1.WorkloadClassInfo{{
		Class:  &raftv1.PutWorkloadClass{Id: wlc, Name: "app"},
		Tokens: []*apiv1.WorkloadTokenInfo{{Id: wlt, Instance: "web1"}}}}})
	n.AddK8sClusters(&apiv1.ListK8SClustersResponse{Clusters: []*apiv1.K8SClusterInfo{{
		Cluster: &raftv1.PutK8SCluster{Id: k8c, Name: "prod"}}}})
	got := OpText(Op(&raftv1.RemoveWorkloadClass{ClassId: wlc}), n) +
		OpText(Op(&raftv1.RevokeWorkloadToken{TokenId: wlt}), n) +
		OpText(Op(&raftv1.RemoveK8SCluster{ClusterId: k8c}), n)
	for _, want := range []string{`"app (` + wlc + `)"`, `"a token of app (` + wlt + `)"`, `"prod (` + k8c + `)"`} {
		if !strings.Contains(got, want) {
			t.Errorf("OpText without %s:\n%s", want, got)
		}
	}
}

// TestOpTextGatekeeper (plan 79 step f1): the ID of a gatekeeper shows with its name, so that the review of a pause
// or a revocation names it.
func TestOpTextGatekeeper(t *testing.T) {
	gtk := "gtk_01M8T0K3R4Q5W6E7R8T9Y0U1I2"
	n := Names{}
	n.AddGatekeepers(&apiv1.ListGatekeepersResponse{Gatekeepers: []*apiv1.GatekeeperInfo{{Id: gtk, Name: "wonko"}}})
	if got := OpText(Op(&raftv1.PauseGatekeeper{GatekeeperId: gtk}), n); !strings.Contains(got, `"wonko (`+gtk+`)"`) {
		t.Errorf("OpText: %s", got)
	}
}
