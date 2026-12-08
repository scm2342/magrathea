package fsm

import (
	"bytes"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// TestExportDocument (plan 43 step a): the export of a state with each object type names the objects (no IDs), leaves
// out the defaults of the operations, and writes a canonical form that reads and writes to the same bytes.
func TestExportDocument(t *testing.T) {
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
