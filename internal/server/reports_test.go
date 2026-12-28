package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/reports"
	"github.com/scm2342/magrathea/internal/sign"
)

// reportingEnv is a network with a reporting grant that the laptop accepted.
type reportingEnv struct {
	*env
	laptop *agent
	doc    string
	hash   []byte
	limits *signv1.ReportingGrant
}

func newReportingEnv(t *testing.T, g *signv1.ReportingGrant) *reportingEnv {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	doc := mustID(ids.Document)
	if res := e.changeSet(laptop, op(&raftv1.PutDocument{DocumentId: doc, Type: consent.TypeReporting, Title: "Diagnosis",
		Target: "network", Reporting: g})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	r := &reportingEnv{env: e, laptop: laptop, doc: doc}
	var raw []byte
	if err := e.state.QueryRow(`SELECT hash, limits FROM document_versions WHERE document_id = ?`, doc).
		Scan(&r.hash, &raw); err != nil {
		t.Fatal(err)
	}
	r.limits = &signv1.ReportingGrant{}
	if err := proto.Unmarshal(raw, r.limits); err != nil {
		t.Fatal(err)
	}
	r.grant(laptop, "accept")
	return r
}

// grant records an acceptance or a withdrawal of the device, signed with its key (RecordGrant).
func (r *reportingEnv) grant(a *agent, action string) {
	r.t.Helper()
	var user string
	if err := r.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, a.id).Scan(&user); err != nil {
		r.t.Fatal(err)
	}
	acc := &signv1.Acceptance{Version: 1, NetworkId: r.net.NetworkID, DocumentId: r.doc, Hash: r.hash, UserId: user,
		DeviceId: a.id, TimeMs: r.srv.cfg.Now().UnixMilli(), Action: action, Accepter: consent.AccepterDevice}
	signed, err := sign.SignMessage(sign.PurposeConsent, acc, a.signer)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := a.client.RecordGrant(context.Background(), connect.NewRequest(&apiv1.RecordGrantRequest{Acceptance: signed})); err != nil {
		r.t.Fatal(err)
	}
}

func (r *reportingEnv) build(seq uint64, connects []connstat.Connect) []*signv1.DeviceReport {
	return reports.Build(reports.Input{Grant: r.limits, VersionHash: r.hash, Seq: seq, Connects: connects,
		Hosts: []*apiv1.ReportHost{{Ip4: "10.0.0.1", Kind: reports.KindServerNode, Id: r.net.NodeID}},
		Health: reports.Health{Version: "0.53.0", Platform: "linux/amd64", Access: reports.AccessOK,
			Certificate: reports.CertValid}})
}

var someConnects = []connstat.Connect{{Peer: "10.0.0.1", DurationMs: 70, Path: connstat.PathDirect},
	{Peer: "10.0.0.9", DurationMs: 900, Path: connstat.PathRelay}}

// TestDeviceReports (plan 65 §3.6, §10; R-10, R-11, S2-14): the node takes the reports of the long-poll only for the
// accepted version, its classes and levels, once each half interval and with a newer sequence number; the identified
// values go into the local database, the anonymous ones only into the window of the leader; the withdrawal deletes
// the values.
func TestDeviceReports(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
		{Name: consent.ClassHealth, Level: consent.LevelIdentified},
		{Name: consent.ClassServices, Level: consent.LevelAnonymous},
		{Name: consent.ClassPeerKinds, Level: consent.LevelAnonymous}}})
	ctx := context.Background()
	if !r.srv.reportsOn(ctx) {
		t.Fatal("the node takes no reports")
	}
	// The bundle has the hosts that are not devices of users (S2-09): the server node, not the laptop.
	snap, err := r.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hosts := r.srv.bundleFor(snap, r.laptop.id).GetReportHosts()
	if len(hosts) != 1 || hosts[0].GetKind() != reports.KindServerNode || hosts[0].GetId() != r.net.NodeID {
		t.Errorf("the report hosts: %v", hosts)
	}
	// The long-poll: the node says that it takes reports, and takes them.
	var resp *connect.Response[apiv1.WatchConfigResponse]
	resp, err = r.laptop.client.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{
		Reports: r.build(1, someConnects)}))
	if err != nil || !resp.Msg.GetReports() {
		t.Fatalf("WatchConfig: %v %v", resp, err)
	}
	var rows int
	var class string
	if err := r.local.QueryRow(`SELECT count(*), coalesce(max(class), '') FROM local_reports WHERE device_id = ?`,
		r.laptop.id).Scan(&rows, &class); err != nil || rows != 1 || class != consent.ClassHealth {
		t.Fatalf("the identified values: %d rows, %s, %v", rows, class, err)
	}
	// R-11: the anonymous classes are not in the local database, the state or the log of the node with the device.
	r.srv.reports.mu.Lock()
	o := r.srv.reports.windows[string(r.hash)]
	r.srv.reports.mu.Unlock()
	if o == nil || o.w.Empty() {
		t.Fatal("the anonymous report is not in the window of the leader")
	}
	// The rate: a second report in the same interval is refused.
	if n := r.srv.takeReports(ctx, r.laptop.id, r.build(5, someConnects)); n != 0 {
		t.Errorf("%d reports in the same interval", n)
	}
	r.srv.reports.mu.Lock()
	r.srv.reports.last = nil
	r.srv.reports.mu.Unlock()
	// An old sequence number, another version, a class outside the version.
	if n := r.srv.takeReports(ctx, r.laptop.id, r.build(1, someConnects)); n != 0 {
		t.Errorf("an old sequence number: %d taken", n)
	}
	other := r.build(10, someConnects)
	other[0].VersionHash = []byte("other")
	if n := r.srv.takeReports(ctx, r.laptop.id, other[:1]); n != 0 {
		t.Errorf("another version: %d taken", n)
	}
	peers := &signv1.DeviceReport{VersionHash: r.hash, Seq: 11, Level: consent.LevelIdentified,
		Peers: []*signv1.ReportCell{{Target: "10.0.0.9", Times: reports.NewHistogram()}}}
	if n := r.srv.takeReports(ctx, r.laptop.id, []*signv1.DeviceReport{peers}); n != 0 {
		t.Errorf("the class peers outside the version: %d taken", n)
	}
	if n := r.srv.takeReports(ctx, r.laptop.id, r.build(12, someConnects)); n != 2 {
		t.Errorf("a valid report: %d taken", n)
	}
	// The window of the day: the leader submits it; one user is below the minimum group size.
	r.srv.reports.mu.Lock()
	for _, o := range r.srv.reports.windows {
		o.w.DayMs -= reports.Day.Milliseconds()
	}
	r.srv.reports.mu.Unlock()
	if err := r.srv.ReportStep(ctx, true); err != nil {
		t.Fatal(err)
	}
	wins, err := fsm.ReportWindows(ctx, r.state, r.net.NetworkID, 0, 0)
	if err != nil || len(wins) != 2 {
		t.Fatalf("the windows: %v %v", wins, err)
	}
	for _, c := range wins {
		if len(c.Class.GetCells()) != 0 || c.Class.GetHidden() == 0 {
			t.Errorf("a cell of one user is shown: %v", c.Class)
		}
	}
	b, _ := proto.Marshal(wins[0].Class)
	if strings.Contains(string(b), r.laptop.id) {
		t.Error("the device is in the window")
	}
	// The withdrawal deletes the identified values (§4.1).
	r.grant(r.laptop, "withdraw")
	if n := r.srv.takeReports(ctx, r.laptop.id, r.build(20, someConnects)); n != 0 {
		t.Errorf("after the withdrawal: %d taken", n)
	}
	if err := r.srv.PruneReports(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.local.QueryRow(`SELECT count(*) FROM local_reports`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("after the withdrawal: %d rows %v", rows, err)
	}
}

// TestReportWindowRules (plan 65 §3.2, R-02): the state machine refuses a window with a cell below the minimum group
// size, a class at the level identified, and a second window of the same day.
func TestReportWindowRules(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{MinGroup: 2, Classes: []*signv1.ReportingClass{
		{Name: consent.ClassHealth, Level: consent.LevelIdentified},
		{Name: consent.ClassPeerKinds, Level: consent.LevelAnonymous}}})
	ctx := context.Background()
	day := reports.DayOf(time.Now()) - reports.Day.Milliseconds()
	cell := func(users uint32) *raftv1.ReportWindowCell {
		return &raftv1.ReportWindowCell{Target: reports.TargetUserDevice, Users: users, Times: reports.NewHistogram()}
	}
	win := func(class string, users uint32) *raftv1.ReportWindow {
		return &raftv1.ReportWindow{DayMs: day, DocumentId: r.doc, VersionHash: r.hash, Classes: []*raftv1.ReportWindowClass{
			{Name: class, Cells: []*raftv1.ReportWindowCell{cell(users)}}}}
	}
	if err := r.srv.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_WINDOW, win(consent.ClassPeerKinds, 1)); err == nil {
		t.Error("a cell of one user")
	}
	if err := r.srv.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_WINDOW, win(consent.ClassHealth, 3)); err == nil {
		t.Error("an identified class in a window")
	}
	if err := r.srv.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_WINDOW, win(consent.ClassPeerKinds, 2)); err != nil {
		t.Fatal(err)
	}
	if err := r.srv.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_WINDOW, win(consent.ClassPeerKinds, 2)); err == nil {
		t.Error("a second window of the same day")
	}
	// The deletion after the retention (30 days for peer-kinds), with the day of a newer window.
	later := win(consent.ClassPeerKinds, 2)
	later.DayMs = day + 31*reports.Day.Milliseconds()
	if err := r.srv.submitNode(ctx, raftv1.CommandType_COMMAND_TYPE_REPORT_WINDOW, later); err == nil {
		t.Error("a window of a day in the future")
	}
	wins, err := fsm.ReportWindows(ctx, r.state, r.net.NetworkID, 0, 0)
	if err != nil || len(wins) != 1 || wins[0].Class.GetCells()[0].GetUsers() != 2 {
		t.Fatalf("the windows: %v %v", wins, err)
	}
}

// TestMissingReports (plan 65 §3.4, A2-20): the presence carries the last report of a device to the node, the device
// list shows it, and after the end of a UTC day the leader records an alert for each device that was connected for
// more than 3 intervals without a report (and one audit event with the IDs).
func TestMissingReports(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
		{Name: consent.ClassHealth, Level: consent.LevelIdentified}}})
	ctx := context.Background()
	var ip, user string
	if err := r.state.QueryRow(`SELECT ip4, owner_user_id FROM devices WHERE id = ?`, r.laptop.id).Scan(&ip, &user); err != nil {
		t.Fatal(err)
	}
	if n := r.srv.takeReports(ctx, r.laptop.id, r.build(1, someConnects)); n != 1 {
		t.Fatalf("%d reports taken", n)
	}
	tunnels := []netip.Addr{netip.MustParseAddr(ip)}
	if n, err := r.srv.ReportPresence(ctx, tunnels); err != nil || n != 1 {
		t.Fatalf("the presence: %d %v", n, err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user,
		ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	resp, err := (&adminService{r.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
	if err != nil || len(resp.Msg.GetDevices()) != 1 || resp.Msg.GetDevices()[0].GetLastReportMs() == 0 {
		t.Fatalf("the last report in the device list: %v %v", resp, err)
	}
	// The device stays connected for 2 days, without a report: from 01:00 UTC of a day (one end of a day in the
	// first 26 hours).
	start := time.UnixMilli(reports.DayOf(r.srv.cfg.Now())).Add(25 * time.Hour)
	at := func(d time.Duration) {
		t.Helper()
		r.srv.cfg.Now = func() time.Time { return start.Add(d) }
		if _, err := r.srv.ReportPresence(ctx, tunnels); err != nil {
			t.Fatal(err)
		}
		r.srv.reports.mu.Lock()
		r.srv.reports.prunedAt = time.Time{}
		r.srv.reports.mu.Unlock()
		if err := r.srv.ReportStep(ctx, true); err != nil {
			t.Fatal(err)
		}
	}
	alerts := func() int {
		t.Helper()
		var n int
		// The node writes its audit events into its local database first.
		if err := r.local.QueryRow(`SELECT count(*) FROM local_audit_events
			WHERE instr(CAST(payload AS TEXT), 'reports.missing') > 0`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for d := time.Duration(0); d <= 26*time.Hour; d += 30 * time.Minute {
		at(d)
	}
	if n := alerts(); n != 1 {
		t.Fatalf("%d summaries after the end of the day", n)
	}
	var details string
	if err := r.local.QueryRow(`SELECT CAST(payload AS TEXT) FROM local_audit_events
		WHERE instr(CAST(payload AS TEXT), 'reports.missing') > 0`).Scan(&details); err != nil ||
		!strings.Contains(details, r.laptop.id) {
		t.Errorf("the summary: %s %v", details, err)
	}
	// A device that reports is not missing: a report each 10 minutes from then on. The summary of the second day
	// (the laptop until its first report) comes; the third day has none.
	for d := 26 * time.Hour; d <= 52*time.Hour; d += 10 * time.Minute {
		r.srv.cfg.Now = func() time.Time { return start.Add(d) }
		r.srv.reports.mu.Lock()
		r.srv.reports.last = nil
		r.srv.reports.mu.Unlock()
		seq := uint64(10 + d/time.Minute)
		if n := r.srv.takeReports(ctx, r.laptop.id, r.build(seq, someConnects)); n != 1 {
			t.Fatalf("at %v: %d reports taken", d, n)
		}
		at(d)
	}
	r.srv.reports.mu.Lock()
	missing := len(r.srv.reports.missing)
	r.srv.reports.mu.Unlock()
	if n := alerts(); n != 2 || missing != 0 {
		t.Fatalf("%d summaries after the third day, %d missing devices", n, missing)
	}
}

// TestServiceDeviceReports (plan 65 §3.5, question 566): the node takes the reports of a service device only while an
// owner requests them, for the current version; its anonymous values count as one member of the group.
func TestServiceDeviceReports(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{MinGroup: 2, Classes: []*signv1.ReportingClass{
		{Name: consent.ClassHealth, Level: consent.LevelIdentified},
		{Name: consent.ClassPeerKinds, Level: consent.LevelAnonymous}}})
	ctx := context.Background()
	prf := mustID(ids.Profile)
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := r.changeSet(r.laptop, op(&raftv1.PutProfile{Id: prf, Name: "kiosk", OutageBudgetMs: 24 * 3600_000,
		BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: r.proofKey(value)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	kiosk := r.enroll(value, "kiosk-1")
	if n := r.srv.takeReports(ctx, kiosk.id, r.build(1, someConnects)); n != 0 {
		t.Fatalf("without a request: %d taken", n)
	}
	if res := r.changeSet(r.laptop, op(&raftv1.SetServiceReporting{DeviceId: kiosk.id, On: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if n := r.srv.takeReports(ctx, kiosk.id, r.build(2, someConnects)); n != 2 {
		t.Fatalf("with the request: %d taken", n)
	}
	var user string
	if err := r.local.QueryRow(`SELECT user_id FROM local_reports WHERE device_id = ?`, kiosk.id).Scan(&user); err != nil ||
		user != "" {
		t.Errorf("the identified value of the service device: %q %v", user, err)
	}
	// The laptop and the kiosk are two members of the group: the cell is shown.
	if n := r.srv.takeReports(ctx, r.laptop.id, r.build(3, someConnects)); n != 2 {
		t.Fatalf("the laptop: %d taken", n)
	}
	r.srv.reports.mu.Lock()
	for _, o := range r.srv.reports.windows {
		o.w.DayMs -= reports.Day.Milliseconds()
	}
	r.srv.reports.mu.Unlock()
	if err := r.srv.ReportStep(ctx, true); err != nil {
		t.Fatal(err)
	}
	wins, err := fsm.ReportWindows(ctx, r.state, r.net.NetworkID, 0, 0)
	if err != nil || len(wins) != 1 || len(wins[0].Class.GetCells()) != 1 || wins[0].Class.GetCells()[0].GetUsers() != 2 {
		t.Fatalf("the window: %v %v", wins, err)
	}
	// Off: no more reports, and the deletion of the values.
	if res := r.changeSet(r.laptop, op(&raftv1.SetServiceReporting{DeviceId: kiosk.id})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	r.srv.reports.mu.Lock()
	r.srv.reports.last = nil
	r.srv.reports.mu.Unlock()
	if n := r.srv.takeReports(ctx, kiosk.id, r.build(4, someConnects)); n != 0 {
		t.Errorf("after off: %d taken", n)
	}
	if err := r.srv.PruneReports(ctx); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := r.local.QueryRow(`SELECT count(*) FROM local_reports WHERE device_id = ?`, kiosk.id).Scan(&rows); err != nil ||
		rows != 0 {
		t.Errorf("after off: %d values %v", rows, err)
	}
}

// TestReportUnknownServices (S-498, SR-2026-12-23): the node drops each cell of services whose host is not in the
// state, before it stores or forwards the report (invented IDs do not grow the store or the window of the leader).
func TestReportUnknownServices(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
		{Name: consent.ClassServices, Level: consent.LevelIdentified}}})
	ctx := context.Background()
	known := reports.KindServerNode + ":" + r.net.NodeID
	cells := []*signv1.ReportCell{{Target: known, Times: reports.NewHistogram()},
		{Target: reports.KindService + ":svc_unknown", Times: reports.NewHistogram()}}
	slices.SortFunc(cells, func(a, b *signv1.ReportCell) int { return strings.Compare(a.GetTarget(), b.GetTarget()) })
	rep := &signv1.DeviceReport{VersionHash: r.hash, Seq: 1, Level: consent.LevelIdentified, Services: cells}
	if n := r.srv.takeReports(ctx, r.laptop.id, []*signv1.DeviceReport{rep}); n != 1 {
		t.Fatalf("%d taken", n)
	}
	var payload []byte
	if err := r.local.QueryRow(`SELECT payload FROM local_reports WHERE device_id = ? AND class = ?`, r.laptop.id,
		consent.ClassServices).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	got := &signv1.DeviceReport{}
	if err := proto.Unmarshal(payload, got); err != nil {
		t.Fatal(err)
	}
	if len(got.GetServices()) != 1 || got.GetServices()[0].GetTarget() != known {
		t.Fatalf("the stored services: %v", got.GetServices())
	}
}

// TestStatisticsReadLimit (S-504, SR-2026-12-23): ListReportWindows has a rate limit for each reader, and the first
// read of a day is one audit event for each reader and "MCP or not", not for each origin of the request.
func TestStatisticsReadLimit(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
		{Name: consent.ClassPeerKinds, Level: consent.LevelAnonymous}}})
	l := DefaultLimits()
	l.TokenBurst, l.TokenEvery = 5, time.Hour
	r.srv.limits = newLimiters(l)
	ctx := context.Background()
	var user string
	if err := r.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, r.laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	limited := 0
	for i := range 20 {
		_, err := (&adminService{r.srv}).ListReportWindows(sctx, connect.NewRequest(&apiv1.ListReportWindowsRequest{
			Origin: fmt.Sprintf("tool-%d", i)}))
		if connect.CodeOf(err) == connect.CodeResourceExhausted {
			limited++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	var audits int
	if err := r.local.QueryRow(`SELECT count(*) FROM local_audit_events WHERE instr(payload, ?) > 0`,
		[]byte(auditReportStatistics)).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if limited != 15 || audits != 1 {
		t.Fatalf("%d calls limited (want 15), %d audit events (want 1)", limited, audits)
	}
}

// TestReportHostsOfThePolicy (S-516, S-519; SR-2026-12-23): the bundle names only the hosts that the policy gives to the
// device, after the gate check/fixes-0.58; and the node drops a peer that the policy does not give.
func TestReportHostsOfThePolicy(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
		{Name: consent.ClassHealth, Level: consent.LevelIdentified}}})
	ctx := context.Background()
	bob := mustID(ids.User)
	if res := r.changeSet(r.laptop, op(&raftv1.CreateUser{Id: bob, Login: "bob", DisplayName: "Bob"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	phone := r.enroll(r.makeUserToken(r.laptop, bob, "auto"), "phone")
	related := func() bool {
		t.Helper()
		snap, err := r.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !snap.related(r.laptop.id, r.net.NodeID) || snap.related(r.laptop.id, "dev_unknown") {
			t.Error("the server node is not related, or an unknown host is")
		}
		return snap.related(r.laptop.id, phone.id)
	}
	policySet := func(text string) {
		t.Helper()
		if res := r.changeSet(r.laptop, op(&raftv1.SetPolicy{Text: text})); res.Rejected() {
			t.Fatal(res.Reason)
		}
	}
	policySet("allow from user:bob to device:laptop tcp/22\n")
	if !related() {
		t.Error("the laptop admits the phone, but they are not related")
	}
	policySet("allow from user:alice to device:laptop tcp/22\n")
	if related() {
		t.Error("the policy gives no tunnel between the laptop and the phone")
	}
	// S-519: the node stores the peer that the policy gives (the server node), not the phone.
	var phoneIP, nodeIP string
	if err := r.state.QueryRow(`SELECT (SELECT ip4 FROM devices WHERE id = ?), (SELECT ip4 FROM nodes WHERE id = ?)`,
		phone.id, r.net.NodeID).Scan(&phoneIP, &nodeIP); err != nil {
		t.Fatal(err)
	}
	limits := &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassPeers,
		Level: consent.LevelIdentified, RetentionMs: time.Hour.Milliseconds()}}}
	if err := r.srv.storeReport(ctx, r.laptop.id, &fsm.ReportingAcceptance{DocumentID: r.doc, Version: 1, Hash: r.hash,
		Limits: limits, Current: limits}, &signv1.DeviceReport{VersionHash: r.hash, Seq: 1, Level: consent.LevelIdentified,
		Peers: []*signv1.ReportCell{{Target: phoneIP, Times: reports.NewHistogram()},
			{Target: nodeIP, Times: reports.NewHistogram()}}}, r.srv.cfg.Now()); err != nil {
		t.Fatal(err)
	}
	var payload []byte
	if err := r.local.QueryRow(`SELECT payload FROM local_reports WHERE class = ?`, consent.ClassPeers).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	stored := &signv1.DeviceReport{}
	if err := proto.Unmarshal(payload, stored); err != nil {
		t.Fatal(err)
	}
	if p := stored.GetPeers(); len(p) != 1 || p[0].GetTarget() != r.net.NodeID {
		t.Errorf("the stored peers: %v, want only the server node", p)
	}
	// The bundle: a service device that the policy does not give; before the gate, it is in the bundle.
	prf := mustID(ids.Profile)
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := r.changeSet(r.laptop, op(&raftv1.PutProfile{Id: prf, Name: "kiosk", OutageBudgetMs: 24 * 3600_000,
		BootstrapLifetimeMs: 90 * 24 * 3600_000, ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: r.proofKey(value)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	kiosk := r.enroll(value, "kiosk-1")
	named := func() bool {
		t.Helper()
		snap, err := r.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(r.srv.bundleFor(snap, r.laptop.id).GetReportHosts(),
			func(h *apiv1.ReportHost) bool { return h.GetId() == kiosk.id })
	}
	if named() {
		t.Error("the bundle names a service device that the policy does not give")
	}
	policySet("allow from user:alice to device:kiosk-1 tcp/22")
	if !named() {
		t.Error("the bundle does not name the service device that the policy gives")
	}
	policySet("allow from user:alice to device:laptop tcp/22")
	if _, err := r.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, fsm.FeatureFixes058); err != nil {
		t.Fatal(err)
	}
	r.srv.cacheMu.Lock()
	r.srv.cache = nil
	r.srv.cacheMu.Unlock()
	if !named() {
		t.Error("another bundle than release 0.57 before the gate")
	}
}

// TestRemovedNodeReports (S-513, SR-2026-12-23): a server node that sees its removal deletes the identified values.
func TestRemovedNodeReports(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
		{Name: consent.ClassHealth, Level: consent.LevelIdentified}}})
	ctx := context.Background()
	if n := r.srv.takeReports(ctx, r.laptop.id, r.build(1, someConnects)); n != 1 {
		t.Fatalf("%d taken", n)
	}
	rows := func() (n int) {
		t.Helper()
		if err := r.srv.PruneReports(ctx); err != nil {
			t.Fatal(err)
		}
		if err := r.local.QueryRow(`SELECT count(*) FROM local_reports`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := rows(); n != 1 {
		t.Fatalf("%d rows of an active node", n)
	}
	if _, err := r.state.Exec(`UPDATE nodes SET state = 'removed' WHERE id = ?`, r.net.NodeID); err != nil {
		t.Fatal(err)
	}
	if n := rows(); n != 0 {
		t.Errorf("%d rows after the removal of the node", n)
	}
}

// TestOwnReportsReaders (S-518, SR-2026-12-23): the logins of the readers only for a user with a device under the
// reporting grant.
func TestOwnReportsReaders(t *testing.T) {
	r := newReportingEnv(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{
		{Name: consent.ClassHealth, Level: consent.LevelIdentified}}})
	bob := mustID(ids.User)
	if res := r.changeSet(r.laptop, op(&raftv1.CreateUser{Id: bob, Login: "bob", DisplayName: "Bob"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	readers := func() int {
		t.Helper()
		ctx := context.WithValue(context.Background(), sessionKey{}, &signv1.Session{UserId: bob,
			ExpiresMs: r.srv.cfg.Now().Add(time.Hour).UnixMilli()})
		resp, err := (&adminService{r.srv}).ListOwnReports(ctx, connect.NewRequest(&apiv1.ListOwnReportsRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return len(resp.Msg.GetReaders())
	}
	if _, err := r.state.Exec(`UPDATE users SET state = 'active'`); err != nil { // alice reads (she has credentials)
		t.Fatal(err)
	}
	if n := readers(); n != 0 {
		t.Errorf("%d readers for a user without a device", n)
	}
	r.enroll(r.makeUserToken(r.laptop, bob, "auto"), "phone")
	if n := readers(); n == 0 {
		t.Error("no readers for a user with a device under the grant")
	}
}
