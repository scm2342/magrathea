package fsm

import (
	"bytes"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// TestExportDocument (plan 43 step a): the export of a state with each object type names the objects (no IDs), leaves
// out the defaults of the operations, and writes a canonical form that reads and writes to the same bytes.
// documentState is a state with an object of each type (the tests of plan 43).
func documentState(t *testing.T) *adminNet {
	t.Helper()
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) {
		t.Helper()
		mustApply(t, n.apply(n.changeSetV2(n.owner, ops(o...), v2{stepUp: true})))
	}
	web, staff := n.group("web"), n.group("staff")
	staff.Description = "the staff"
	change(web, staff)
	change(&raftv1.SetGroupMembers{GroupId: staff.Id, UserIds: []string{n.owner.user}})
	srv := n.profile("server", web.Id)
	change(srv)
	change(&raftv1.SetIdleLimit{SubjectId: srv.Id, IdleMs: 0, ConfirmMs: -1})
	change(n.dnsRecord("gitlab", "A", "10.87.0.30"))
	change(n.route("office", []string{"192.168.10.0/24"}, n.owner.device))
	exit := &raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "eu-1", DeviceId: n.owner.device}
	change(exit)
	change(&raftv1.SetExitOffer{TargetKind: "group", TargetId: staff.Id, Mode: "optional", ExitNodeIds: []string{exit.Id},
		KillSwitch: "default"})
	change(&raftv1.SetSetting{Layer: "network", Key: "dns.mode", Value: `"split"`, Rule: "simple"})
	change(&raftv1.SetSetting{Layer: "group", TargetId: staff.Id, Key: "dns.servers", Value: `["1.1.1.1"]`,
		Rule: "locked", Priority: 5})
	change(&raftv1.PutIdp{Id: newID(t, ids.Idp, n.f.now), Name: "corp", Issuer: "https://idp.example.com",
		KeyClaim: "sub", LoginClaim: "preferred_username", Coupling: "account",
		Clients:  []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg-cli", Auth: "none"}},
		Settings: &raftv1.IdpSettings{RefreshIntervalMs: 2 * 3600_000}})
	change(&raftv1.SetPolicy{Text: "allow from group:staff to group:web tcp/443\n"})

	return n
}

func TestExportDocument(t *testing.T) {
	n := documentState(t)
	d, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := netdoc.Write(d)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(out)
	for _, want := range []string{
		"policy: |\n  allow from group:staff to group:web tcp/443\n",
		"staff:\n    description: the staff\n",
		"memberships:\n  staff:\n    - " + n.ownerLogin(t) + "\n  web: []\n",
		"server:\n    approvalMode: auto\n    groups:\n      - web\n",
		"    idle: 0s\n", // off; confirm inherits (absent)
		"  records:\n    - name: gitlab\n      type: A\n      value: 10.87.0.30\n      ttl: 300\n",
		"office:\n    cidrs:\n      - 192.168.10.0/24\n    gateways:\n      - device: owner-laptop\n",
		"  nodes:\n    eu-1:\n      device: owner-laptop\n",
		"      exitNodes:\n        - eu-1\n",
		"dns.mode:\n      value: '\"split\"'\n      rule: simple\n",
		"dns.servers:\n        value: '[\"1.1.1.1\"]'\n        rule: locked\n        priority: 5\n",
		"corp:\n    issuer: https://idp.example.com\n    clients:\n      browser:\n        id: mg-cli\n        auth: none\n    settings:\n      refreshInterval: 2h\n",
		"auditRetention: 365d\n", "presence: true\n", "debugAllowed: true\n", "pathReports:\n    enabled: false\n",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the export has no %q:\n%s", want, doc)
		}
	}
	for _, bad := range []string{"grp_", "prf_", "dev_", "exn_", "idp_0", "keyClaim", "coupling", "confirm:"} {
		if strings.Contains(doc, bad) {
			t.Errorf("the export has %q:\n%s", bad, doc)
		}
	}
	back, err := netdoc.Parse(out)
	if err != nil {
		t.Fatalf("parse of the export: %v\n%s", err, doc)
	}
	again, _ := netdoc.Write(back)
	if !bytes.Equal(out, again) {
		t.Errorf("the round trip changed the export:\n%s\n---\n%s", out, again)
	}
	// Only some types.
	part, err := ExportDocument(ctx, n.db, []string{netdoc.TypeDNS, netdoc.TypePolicy})
	if err != nil || part.DNS == nil || part.Policy == nil || part.Groups != nil || part.Options != nil {
		t.Errorf("a part: %+v %v", part, err)
	}
	if _, err := ExportDocument(ctx, n.db, []string{"firewall"}); err == nil {
		t.Error("an unknown type")
	}
}

// ownerLogin is the login of the owner of the fixture.
func (n *adminNet) ownerLogin(t *testing.T) string {
	var login string
	if err := n.db.QueryRow(`SELECT login FROM users WHERE id = ?`, n.owner.user).Scan(&login); err != nil {
		t.Fatal(err)
	}
	return login
}

// TestPlanDocument (plan 43 step b): the plan of the export has no operation; the plan of a changed document gives the
// operations in the order of §4.3, and after them the export is the document (the property of the check of §8.3).
func TestPlanDocument(t *testing.T) {
	n := documentState(t)
	export := func() *netdoc.Document {
		t.Helper()
		d, err := ExportDocument(ctx, n.db, nil)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	plan := func(doc *netdoc.Document) *netdoc.Plan {
		t.Helper()
		r, err := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
		if err != nil {
			t.Fatal(err)
		}
		p, err := netdoc.Diff(export(), doc, r)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := plan(export()); len(p.Operations) != 0 {
		t.Fatalf("the plan of the export: %v", p.Lines)
	}
	// A copy of the export, then the changes of the admin.
	b, _ := netdoc.Write(export())
	doc, err := netdoc.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	doc.Groups["db"] = netdoc.Group{Description: "the databases"}
	doc.Groups["staff"] = netdoc.Group{Description: "all staff"}
	doc.Memberships["db"] = []string{n.ownerLogin(t)}
	doc.Memberships["staff"] = []string{}
	doc.DNS.Records = []netdoc.DNSRecord{{Name: "ci", Type: "CNAME", Value: "gitlab.home.internal", TTL: 60}}
	delete(doc.Routes, "office")
	delete(doc.Settings.Network, "dns.mode")
	p := doc.Profiles["server"]
	p.Groups = []string{"db", "web"}
	doc.Profiles["server"] = p
	off := false
	doc.Options.Presence = &off
	policy := "allow from group:db to group:web tcp/5432\n"
	doc.Policy = &policy

	pl := plan(doc)
	lines := strings.Join(pl.Lines, "\n")
	for _, want := range []string{"+ group db", "~ group staff: description", "~ memberships staff", "+ dns ci CNAME",
		"- dns gitlab A 10.87.0.30", "- route office", "- setting network dns.mode", "~ profile server",
		"~ option presence", "~ policy"} {
		if !strings.Contains(lines, want) {
			t.Errorf("the plan has no %q:\n%s", want, lines)
		}
	}
	// The order: the policy after the changes and before the deletions; the new group first.
	if i, j := strings.Index(lines, "~ policy"), strings.Index(lines, "- "); i > j || !strings.HasPrefix(lines, "+ group db") {
		t.Errorf("the order:\n%s", lines)
	}
	if pl.Deletions != 4 { // the DNS record, the route, the setting, the member of staff
		t.Errorf("deletions %d:\n%s", pl.Deletions, lines)
	}
	mustApply(t, n.apply(n.changeSetV2(n.owner, pl.Operations, v2{stepUp: true})))
	want, _ := netdoc.Write(doc)
	got, _ := netdoc.Write(export())
	if !bytes.Equal(want, got) {
		t.Errorf("the state after the plan is not the document:\n%s\n---\n%s", want, got)
	}
	if p := plan(doc); len(p.Operations) != 0 {
		t.Errorf("a second plan: %v", p.Lines)
	}
	// Names that the state does not have.
	bad, _ := netdoc.Parse(want)
	bad.Memberships["db"] = []string{"nobody"}
	r, _ := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
	if _, err := netdoc.Diff(export(), bad, r); err == nil || !strings.Contains(err.Error(), "no user") {
		t.Errorf("an unknown login: %v", err)
	}
	other, _ := netdoc.Parse(want)
	other.Network = "office"
	if _, err := netdoc.Diff(export(), other, r); err == nil || !strings.Contains(err.Error(), "network") {
		t.Errorf("another network: %v", err)
	}
}
