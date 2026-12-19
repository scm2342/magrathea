package fsm

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// resultOf returns "result reason" of one extra name of a publication.
func (n *k8sNet) resultOf(pub, name string) string {
	n.t.Helper()
	var r string
	if err := n.db.QueryRow(`SELECT trim(result || ' ' || reason) FROM k8s_name_results WHERE publication_id = ? AND
		name = ?`, pub, name).Scan(&r); err != nil {
		n.t.Fatalf("the result of %s: %v", name, err)
	}
	return r
}

// TestK8sWildcards (plan 59 §4, question 507): the right of a namespace is literal; a wildcard owns its subtree in
// both orders; the refused places; a wildcard elsewhere in the zone waits for an approval.
func TestK8sWildcards(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	k.Namespaces[0].Wildcards = []string{"tools"}
	k.Namespaces[1].Wildcards = []string{"apps"}
	mustApply(t, n.putCluster(k))
	// The field: only below a free label or the label of the own namespace.
	bad := n.namesCluster()
	bad.Id = k.Id
	bad.Namespaces[1].Wildcards = []string{"tools"}
	wantReject(t, n.putCluster(bad), "not below a free label")
	op := n.newOperator(k.Id)
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("*.alice", "web"), extra("*.apps.prod", "web"), extra("*.ext", "web"),
		extra("*.prod", "web"), extra("*.x.prod", "web"), extra("a.*.prod", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	// S-460: *.alice waits as each wildcard elsewhere in the zone; the login refuses it at the approval.
	want := "*.alice waiting NamePending, *.apps.prod applied, *.ext waiting NamePending, *.prod refused " +
		"NameNotPermitted, *.x.prod refused NameNotPermitted, a.*.prod refused NameNotPermitted"
	if got := n.results(); got != want {
		t.Errorf("results\n%s\nwant\n%s", got, want)
	}
	// A name of another owner below the wildcard: refused (the wildcard first).
	other := n.service(k.Id, "web", "other")
	other.Names = []*raftv1.K8SExtraName{extra("x.apps.prod", "web")}
	mustApply(t, n.apply(n.request(op, other)))
	if got := n.resultOf(other.Id, "x.apps.prod"); got != "refused NameConflict" {
		t.Errorf("a name below the wildcard of another publication: %q", got)
	}
	// The other order: the name first, then the wildcard.
	gw.Names = []*raftv1.K8SExtraName{extra("shop.apps.prod", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	mustApply(t, n.apply(n.request(op, other)))
	if got := n.resultOf(other.Id, "x.apps.prod"); got != "applied" {
		t.Errorf("x.apps.prod after the wildcard went: %q", got)
	}
	gw.Names = []*raftv1.K8SExtraName{extra("*.apps.prod", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.resultOf(gw.Id, "*.apps.prod"); got != "refused NameConflict" {
		t.Errorf("a wildcard over the name of another publication: %q", got)
	}
	// With the template {svc}.{ns}, *.tools.prod takes the default names of tools: refused while another Service of
	// tools is published.
	gitlab := n.service(k.Id, "tools", "gitlab")
	mustApply(t, n.apply(n.request(op, gitlab)))
	wiki := n.service(k.Id, "tools", "wiki")
	wiki.Names = []*raftv1.K8SExtraName{extra("*.tools.prod", "tools")}
	mustApply(t, n.apply(n.request(op, wiki)))
	if got := n.resultOf(wiki.Id, "*.tools.prod"); got != "refused NameConflict" {
		t.Errorf("*.tools.prod with another Service of tools: %q", got)
	}
	// A smaller scope removes the wildcard without an approval.
	other.Names = nil
	mustApply(t, n.apply(n.request(op, other)))
	mustApply(t, n.apply(n.request(op, gw)))
	if !strings.Contains(n.names(), "*.apps.prod extra") {
		t.Fatalf("the wildcard after the name went: %q", n.names())
	}
	k.Namespaces[1].Wildcards = nil
	mustApply(t, n.putCluster(k))
	if strings.Contains(n.names(), "*.apps.prod") {
		t.Errorf("a smaller scope keeps the wildcard: %q", n.names())
	}
}

// TestDNSWildcards (plan 59 §4): an admin record *.<parent>; the subtree of its parent is not free for a host, a
// login, a Kubernetes name or a search domain, and the opposite; the gate dns/wildcard.
func TestDNSWildcards(t *testing.T) {
	n := newK8sNet(t)
	var zone string
	if err := n.db.QueryRow(`SELECT dns_zone FROM networks`).Scan(&zone); err != nil {
		t.Fatal(err)
	}
	search := func(domains string) *raftv1.SetSetting {
		return &raftv1.SetSetting{Layer: "network", Key: "dns.search", Value: domains}
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("*.lab", "A", "10.0.0.7")), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("x.lab", "A", "10.0.0.8")), nil))) // the same owner
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("*.cn", "CNAME", "x.lab."+zone)), nil)), "only A and AAAA")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("*", "A", "10.0.0.7")), nil)), "DNS name")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("a.*.lab", "A", "10.0.0.7")), nil)), "DNS name")
	// A host below the wildcard, or with the parent below it.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RenameDevice{DeviceId: n.owner.device, Name: "lab"}), nil)),
		"wildcard")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("*.deep.lab2", "A", "10.0.0.7")), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RenameDevice{DeviceId: n.owner.device, Name: "lab2"}), nil)),
		"wildcard")
	// Below a login or a device: refused.
	var login, device string
	if err := n.db.QueryRow(`SELECT u.login, d.name FROM devices d JOIN users u ON u.id = d.owner_user_id WHERE d.id = ?`,
		n.owner.device).Scan(&login, &device); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("*."+login, "A", "10.0.0.7")), nil)), "below a login")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("*."+device, "A", "10.0.0.7")), nil)), "below a login")
	// A search domain at or below the parent, in both orders.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(search(`["x.lab.`+zone+`"]`)), nil)), "search domain")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(search(`["q.`+zone+`"]`)), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("*.q", "A", "10.0.0.7")), nil)), "search domain")
	// A Kubernetes cluster label below the wildcard.
	k := n.cluster()
	k.Name = "lab"
	wantReject(t, n.putCluster(k), "")
	if got := n.dnsRows(); !strings.Contains(got, "*.lab") {
		t.Errorf("the records %s", got)
	}
}

// TestDNSWildcardsWithoutGate: while a node lacks dns/wildcard, a wildcard and the field wildcards are refused.
func TestDNSWildcardsWithoutGate(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(featureDNSWildcard)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.dnsRecord("*.lab", "A", "10.0.0.7")), nil)), "release 0.51")
}

// TestK8sWildcardBelowOneLabel: a name of one label directly in the zone owns its label: an approved wildcard of
// another publication below it is refused, as a name with more labels (S-461).
func TestK8sWildcardBelowOneLabel(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	k.ZoneNames = []string{"corp"}
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	a := n.service(k.Id, "tools", "a")
	a.Names = []*raftv1.K8SExtraName{extra("corp", "tools")}
	mustApply(t, n.apply(n.request(op, a)))
	if got := n.resultOf(a.Id, "corp"); got != "applied" {
		t.Fatalf("corp: %q", got)
	}
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("*.x.corp", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.resultOf(gw.Id, "*.x.corp"); got != "waiting NamePending" {
		t.Fatalf("before the approval: %q", got)
	}
	mustApply(t, n.applyV2(ops(gw)))
	if got := n.resultOf(gw.Id, "*.x.corp"); got != "refused NameConflict" {
		t.Errorf("a wildcard below the one-label name of another publication after an approval: %q", got)
	}
}
