package fsm

import (
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestReportingGrant (plan 65 §3, §6): the document type reporting with its gate, only owners, one in a network, the
// limits in the hash with the target, the class peers only with the path reports, the requirement with the device
// feature device/reporting, the acceptance of the device, the list of the grants only for an agent that knows the
// type, the risk of a wider version, and the withdrawal that restricts at once.
func TestReportingGrant(t *testing.T) {
	day := int64(86400_000)
	limits := func() *signv1.ReportingGrant {
		return &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth},
			{Name: consent.ClassServices, Level: consent.LevelAnonymous}}}
	}
	put := func(id string, g *signv1.ReportingGrant, required bool) []*raftv1.Operation {
		return ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeReporting, Title: "Diagnosis data",
			Text: "The help desk needs this.", Target: "network", Reporting: g, Required: required, GraceMs: day})
	}

	t.Run("older node", func(t *testing.T) {
		n := newAdminNet(t)
		node := n.f.manifest.GetNodes()[0].GetId()
		older := slices.DeleteFunc(Features(), func(f string) bool { return f == featureReporting })
		mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.52.1",
			Features: older})))
		wantReject(t, n.apply(n.changeSet(n.owner, put(newID(t, ids.Document, n.f.now), limits(), false), nil)),
			"release 0.53")
	})

	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob")
	carol := n.addUser("carol", "admin")
	id := newID(t, ids.Document, n.f.now)
	wantReject(t, n.apply(n.changeSet(carol, put(id, limits(), false), nil)), "")
	wantReject(t, n.apply(n.changeSet(n.owner, put(id, limits(), true), nil)), DeviceFeatureReporting)
	peers := limits()
	peers.Classes = append(peers.Classes, &signv1.ReportingClass{Name: consent.ClassPeers, RetentionMs: day})
	// S-506 (SR-2026-12-23): the command of the message is the real command.
	wantReject(t, n.apply(n.changeSet(n.owner, put(id, peers, false), nil)),
		"magrathea admin paths reports -history <duration> on")
	mustApply(t, n.apply(n.changeSet(n.owner, put(id, limits(), false), nil)))
	d, err := DocumentByHash(ctx, n.db, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.GetKind() != consent.KindGrant || d.GetGenerator() != consent.ReportingGenerator ||
		d.GetReporting().GetTarget() != "network" || d.GetReporting().GetIntervalMs() != 15*60_000 {
		t.Fatalf("the document: %v", d)
	}
	if err := consent.CheckReportingText(d); err != nil || !strings.HasPrefix(d.GetText(), "The help desk needs this.") {
		t.Errorf("the text: %v\n%s", err, d.GetText())
	}
	wantReject(t, n.apply(n.changeSet(n.owner, put(newID(t, ids.Document, n.f.now), limits(), false), nil)),
		"has a reporting grant")
	// The same limits: no new version.
	mustApply(t, n.apply(n.changeSet(n.owner, put(id, limits(), false), nil)))
	if d2, _ := DocumentByHash(ctx, n.db, id, nil); d2.GetVersion() != 1 {
		t.Errorf("the same limits made version %d", d2.GetVersion())
	}

	// The risk: a narrower version is high, a wider one critical (plan 65 §3.3).
	tx, err := n.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	c := &changeSet{net: &network{}, apply: &apply{tx: tx}}
	narrow := limits()
	narrow.Classes = narrow.Classes[:1]
	wide := limits()
	wide.Mcp = true
	if r := c.operationsRisk(put(id, narrow, false)); r != RiskHigh {
		t.Errorf("the risk of a narrower version: %v", r)
	}
	if r := c.operationsRisk(put(id, wide, false)); r != RiskCritical {
		t.Errorf("the risk of a wider version: %v", r)
	}
	// S-489 (SR-2026-12-23): required and "enforce now" of a reporting grant need the owner rule too.
	for _, op := range ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true, GraceMs: day},
		&raftv1.EnforceDocument{DocumentId: id}) {
		if on, err := ownerOperation(ctx, &apply{tx: tx}, n.netID(), op); err != nil || !on {
			t.Errorf("the owner rule of %T: %v %v", op.GetOp(), on, err)
		}
	}
	_ = tx.Rollback()

	// The list of the grants of the device: only for an agent that knows the type.
	if gs, err := DeviceGrants(ctx, n.db, bob.device, n.now); err != nil || slices.ContainsFunc(gs, isReporting) {
		t.Fatalf("an older agent gets the reporting grant: %v %v", gs, err)
	}
	if _, err := n.db.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) VALUES (?, ?, ?, 1, 0, x'', ?)`, bob.device, n.f.payload.GetNetworkId(), n.nodeID(),
		"device/consent\n"+DeviceFeatureReporting); err != nil {
		t.Fatal(err)
	}
	if gs, err := DeviceGrants(ctx, n.db, bob.device, n.now); err != nil || !slices.ContainsFunc(gs, isReporting) {
		t.Fatalf("a new agent does not get the reporting grant: %v %v", gs, err)
	}

	// Required: the device feature enabled; the device waits, accepts, withdraws (restricted at once).
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureReporting}), nil)))
	wantReject(t, n.apply(n.changeSet(carol, ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true,
		GraceMs: day}), nil)), "")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true,
		GraceMs: day}), nil)))
	ws, err := waiting(ctx, n.db, bob.device, n.now)
	if err != nil || len(ws) != 1 || ws[0].typ != consent.TypeReporting || ws[0].deadline != n.now+day {
		t.Fatalf("the waiting reporting grant: %+v %v", ws, err)
	}
	n.now += 1000
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)))
	if ws, err := waiting(ctx, n.db, bob.device, n.now); err != nil || len(ws) != 0 {
		t.Fatalf("waits after the acceptance: %+v %v", ws, err)
	}
	if g, err := deviceGrantType(ctx, n.db, n.netID(), consent.TypeReporting, bob.device, n.now); err != nil || g == nil ||
		g.reporting == nil {
		t.Fatalf("the accepted reporting grant: %v %v", g, err)
	}
	if g, err := deviceGrant(ctx, n.db, n.netID(), bob.device, n.now); err != nil || g != nil {
		t.Errorf("the reporting grant is a debug grant: %v %v", g, err)
	}
	n.now += 1000
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "withdraw", n.now, 0)))
	if !n.restricted(bob.device) {
		t.Fatal("not restricted at once after the withdrawal")
	}

	// Question 567: the class peers with the path reports; the path reports stay on while the grant has peers.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPathReports{On: true, HistoryMs: 2 * day}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, put(id, peers, true), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPathReports{On: false}), nil)), "class peers")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPathReports{On: true, HistoryMs: day / 2}), nil)),
		"class peers")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPathReports{On: true, HistoryMs: day}), nil)))
}

func isReporting(g *apiv1.DeviceGrant) bool {
	return g.GetDocument().GetType() == consent.TypeReporting
}

// TestReportWindowRetention (S-496, SR-2026-12-23): the state deletes a closed window after the retention of its class
// at the next consent step, also when no new window comes; a read skips a window after its retention.
func TestReportWindowRetention(t *testing.T) {
	day := int64(86400_000)
	n := newAdminNet(t)
	n.enableAll()
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: consent.TypeReporting,
		Title: "Diagnosis data", Target: "network", Reporting: &signv1.ReportingGrant{MinGroup: 2,
			Classes: []*signv1.ReportingClass{{Name: consent.ClassServices, Level: consent.LevelAnonymous,
				RetentionMs: 2 * day}}}}), nil)))
	d, err := DocumentByHash(ctx, n.db, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	wday := n.now - n.now%day - day
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_REPORT_WINDOW,
		&raftv1.ReportWindow{DayMs: wday, DocumentId: id, VersionHash: d.GetHash(), Classes: []*raftv1.ReportWindowClass{
			{Name: consent.ClassServices, Cells: []*raftv1.ReportWindowCell{{Target: "user-device", Users: 2,
				Times: &signv1.ReportHistogram{}}}}}})))
	count := func() int {
		t.Helper()
		var c int
		if err := n.db.QueryRow(`SELECT count(*) FROM report_windows`).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	end := wday + day + 2*day // the end of the day of the window, then the retention
	if w, err := ReportWindows(ctx, n.db, n.f.payload.GetNetworkId(), 0, end-1); err != nil || len(w) != 1 {
		t.Fatalf("in the retention: %v %v", w, err)
	}
	if w, err := ReportWindows(ctx, n.db, n.f.payload.GetNetworkId(), 0, end); err != nil || len(w) != 0 {
		t.Fatalf("a read after the retention: %v %v", w, err)
	}
	mustApply(t, n.apply(n.consentStep(end-3600_000)))
	if c := count(); c != 1 {
		t.Fatalf("a step in the retention deleted the window: %d", c)
	}
	mustApply(t, n.apply(n.consentStep(end)))
	if c := count(); c != 0 {
		t.Fatalf("a step after the retention: %d windows", c)
	}
}

// TestReportReadersActing (S-510, SR-2026-12-23): the persons who can read identified values now are the persons with
// a role that acts; a lapsed role (plan 47 §7) does not read, so it is not in the list.
func TestReportReadersActing(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	dora := n.addUser("dora", "debugger")
	n.addUser("eve", "debugger")
	// As after the first login (the harness leaves the users invited), and dora's role lapsed.
	for _, q := range []string{`UPDATE users SET state = 'active'`,
		`INSERT INTO role_states VALUES ('` + dora.user + `', 'debugger', 'lapsed', 1)`} {
		if _, err := n.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := ReportReadersNow(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	var logins []string
	for _, r := range rs {
		logins = append(logins, r.Login)
	}
	if slices.Contains(logins, "dora") || !slices.Contains(logins, "eve") {
		t.Fatalf("the readers now: %v", logins)
	}
}
