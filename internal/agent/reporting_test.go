package agent

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/reports"
)

// reportingDoc is a reporting grant of the network net_1 with the limits g and a valid hash.
func reportingDoc(t *testing.T, g *signv1.ReportingGrant) *apiv1.Document {
	t.Helper()
	return reportingDocOf(t, "net_1", g)
}

// reportingDocOf is reportingDoc in the network networkID.
func reportingDocOf(t *testing.T, networkID string, g *signv1.ReportingGrant) *apiv1.Document {
	t.Helper()
	n, err := consent.NormalizeReporting(g)
	if err != nil {
		t.Fatal(err)
	}
	d := &apiv1.Document{Id: "doc_r", Type: consent.TypeReporting, Kind: consent.KindGrant, Title: "Diagnosis",
		Target: n.GetTarget(), Version: 1, Generator: consent.ReportingGenerator, Reporting: n,
		Text: consent.ReportingGrantText("", n)}
	d.Hash = consent.DocumentHash(networkID, d)
	return d
}

// TestReportingDocumentCheck (plan 65 §3.3, R-03): the agent takes a reporting grant only with its hash and the text
// of its limits.
func TestReportingDocumentCheck(t *testing.T) {
	d := reportingDoc(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth}}})
	if err := checkReportingDocument("net_1", d); err != nil {
		t.Fatal(err)
	}
	if err := checkReportingDocument("net_2", d); err == nil {
		t.Error("a grant of another network is accepted")
	}
	other := proto.CloneOf(d)
	other.Reporting.Mcp = true // a node gives other limits than the text
	other.Hash = consent.DocumentHash("net_1", other)
	if err := checkReportingDocument("net_1", other); err == nil {
		t.Error("limits that the text does not have are accepted")
	}
}

// TestReportingSync (plan 65 §3.4): the copy ends with the grant (a retirement, another target, the version not
// accepted); a wider new version keeps the old copy until the user accepts it.
func TestReportingSync(t *testing.T) {
	a := newAgent(t.TempDir(), nil)
	a.state = &State{DeviceID: "dev_1", UserDevice: true}
	d := reportingDoc(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth}}})
	raw, _ := proto.Marshal(d.GetReporting())
	cp := &ReportingCopy{DocumentID: d.GetId(), Hash: d.GetHash(), Content: raw, AcceptedMs: 5, UserID: "usr_1"}
	setCopy(a, cp)
	a.syncReporting(t.Context(), []*apiv1.DeviceGrant{{Document: d, AcceptedMs: 5}}, "usr_1")
	if a.reportingCopy() == nil {
		t.Fatal("the accepted version is dropped")
	}
	wider := reportingDoc(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth}},
		Mcp: true})
	a.syncReporting(t.Context(), []*apiv1.DeviceGrant{{Document: wider}}, "usr_1")
	if a.reportingCopy() == nil || a.reportingCopy().GetMcp() {
		t.Fatalf("a wider version replaced the copy: %v", a.reportingCopy())
	}
	a.syncReporting(t.Context(), []*apiv1.DeviceGrant{{Document: d}}, "usr_1")
	if a.reportingCopy() != nil {
		t.Fatal("the copy stays when the node does not have its version as accepted")
	}
	setCopy(a, cp)
	a.syncReporting(t.Context(), nil, "usr_1")
	if a.reportingCopy() != nil {
		t.Fatal("the copy of a retired grant stays")
	}
}

// TestServiceReportingCopy (plan 65 §3.5): the local consent of a service device sends only its classes; the copy
// stays while the list has the request of an owner (AcceptedMs: the time of the request), a wider version keeps it,
// and the end of the request ends it.
func TestServiceReportingCopy(t *testing.T) {
	a := newAgent(t.TempDir(), nil)
	a.state = &State{DeviceID: "dev_k"}
	d := reportingDoc(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth},
		{Name: consent.ClassServices}}})
	raw, _ := proto.Marshal(d.GetReporting())
	cp := &ReportingCopy{DocumentID: d.GetId(), Hash: d.GetHash(), Content: raw, AcceptedMs: 5, Service: true,
		Classes: []string{consent.ClassServices}}
	setCopy(a, cp)
	g := a.state.Reporting.sendLimits()
	if len(g.GetClasses()) != 1 || g.GetClasses()[0].GetName() != consent.ClassServices {
		t.Fatalf("the classes of the local consent: %v", g)
	}
	if len(a.state.Reporting.limits().GetClasses()) != 2 {
		t.Fatal("the copy lost the classes of the version")
	}
	a.syncReporting(t.Context(), []*apiv1.DeviceGrant{{Document: d, AcceptedMs: 1}}, "")
	if a.reportingCopy() == nil {
		t.Fatal("the copy ends while an owner requests the reports")
	}
	wider := reportingDoc(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth},
		{Name: consent.ClassServices}}, Mcp: true})
	a.syncReporting(t.Context(), []*apiv1.DeviceGrant{{Document: wider, AcceptedMs: 1}}, "")
	if c := a.reportingCopy(); c == nil || c.GetMcp() {
		t.Fatalf("a wider version replaced the local consent: %v", c)
	}
	a.syncReporting(t.Context(), nil, "")
	if a.reportingCopy() != nil {
		t.Fatal("the copy stays after the end of the request")
	}
}

func setCopy(a *Agent, cp *ReportingCopy) {
	c := *cp
	a.mu.Lock()
	a.state.Reporting = &c
	a.mu.Unlock()
}

// TestDueReports (plan 65 §3.4, §10): the agent sends the classes of its copy once each interval, only when the node
// takes reports; the sequence number grows; the reports of the last 24 hours stay for the view of the device.
func TestDueReports(t *testing.T) {
	a := newAgent(t.TempDir(), nil)
	now := time.UnixMilli(1_800_000_000_000)
	a.opt.Now = func() time.Time { return now }
	connects := []connstat.Connect{{TimeMs: now.Add(-time.Minute).UnixMilli(), Peer: "10.0.0.1", DurationMs: 90,
		Path: connstat.PathDirect}, {TimeMs: now.Add(-2 * time.Minute).UnixMilli(), Peer: "10.0.0.5",
		DurationMs: 900, Path: connstat.PathRelay}}
	a.opt.Connects = func() []connstat.Connect { return connects }
	a.state = &State{DeviceID: "dev_1", UserDevice: true}
	d := reportingDoc(t, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth},
		{Name: consent.ClassServices, Level: consent.LevelAnonymous}}})
	raw, _ := proto.Marshal(d.GetReporting())
	setCopy(a, &ReportingCopy{DocumentID: d.GetId(), Hash: d.GetHash(), Content: raw, AcceptedMs: 5, UserID: "usr_1",
		Seq: 3})
	due := func(b *apiv1.ConfigBundle) []*signv1.DeviceReport {
		a.sending.syncedMs = now.UnixMilli() // no list of the grants in this test
		return a.dueReports(t.Context(), b)
	}
	b := &apiv1.ConfigBundle{ReportHosts: []*apiv1.ReportHost{{Ip4: "10.0.0.1", Kind: "server-node", Id: "nod_1"}}}
	if rs := due(b); rs != nil {
		t.Fatalf("reports before the node takes them: %v", rs)
	}
	a.reports.Store(true)
	saver := true // Android: the battery saver (plan 65 §3.4)
	a.opt.PowerSave = func() bool { return saver }
	if rs := due(b); rs != nil {
		t.Fatalf("reports with the battery saver on: %v", rs)
	}
	saver = false
	rs := due(b)
	if len(rs) != 2 || rs[0].GetSeq() != 3 || rs[1].GetSeq() != 4 || rs[0].GetHealth().GetTunnels() != 2 ||
		len(rs[1].GetServices()) != 1 || rs[1].GetServices()[0].GetTarget() != "server-node:nod_1" {
		t.Fatalf("reports: %v", rs)
	}
	for _, r := range rs {
		if err := reports.Check(r, d.GetReporting()); err != nil {
			t.Errorf("a report that a node refuses: %v", err)
		}
	}
	a.sentReports(rs)
	if a.reportingCopyState().Seq != 5 || len(a.SentReports()) != 2 {
		t.Errorf("after the report: seq %d, %d sent", a.reportingCopyState().Seq, len(a.SentReports()))
	}
	if rs := due(b); rs != nil {
		t.Errorf("a report before the interval: %v", rs)
	}
	now = now.Add(15 * time.Minute)
	if rs := due(b); len(rs) != 2 || rs[0].GetHealth().GetTunnels() != 0 || rs[0].GetSeq() != 5 {
		t.Errorf("the next report: %v", rs)
	}
	now = now.Add(time.Hour)
	if rs := due(b); len(rs) != 2 || rs[0].GetHealth().GetTimes() == nil {
		t.Errorf("no histogram of health after one hour: %v", rs)
	}
	// The end of the grant: no report.
	setCopy(a, &ReportingCopy{DocumentID: d.GetId(), Hash: d.GetHash(), Content: raw})
	now = now.Add(time.Hour)
	if rs := due(b); len(rs) != 2 {
		t.Fatalf("reports: %v", rs)
	}
	a.mu.Lock()
	a.state.Reporting = nil
	a.mu.Unlock()
	if rs := due(b); rs != nil {
		t.Errorf("reports without a copy: %v", rs)
	}
}

func (a *Agent) reportingCopyState() ReportingCopy {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return *a.state.Reporting
}

// TestReportReadsStatus (plan 65 §4): the status has the reads of the last list of the grants, and a read drops out
// after 24 hours on the local clock (before the next list).
func TestReportReadsStatus(t *testing.T) {
	a := newAgent(t.TempDir(), nil)
	now := time.UnixMilli(1_800_000_000_000)
	a.opt.Now = func() time.Time { return now }
	if r := a.currentReportReads(); r != nil {
		t.Fatalf("reads before a list: %v", r)
	}
	a.setReportReads([]*apiv1.DeviceReportRead{{TimeMs: now.Add(-time.Hour).UnixMilli(), Classes: []string{"health"}},
		{TimeMs: now.Add(-23 * time.Hour).UnixMilli(), Classes: []string{"peers"}}})
	if r := a.currentReportReads(); len(r) != 2 || r[0].GetClasses()[0] != "health" {
		t.Fatalf("the reads: %v", r)
	}
	now = now.Add(2 * time.Hour)
	if r := a.currentReportReads(); len(r) != 1 || r[0].GetClasses()[0] != "health" {
		t.Errorf("after 25 hours: %v", r)
	}
}

// TestAcceptReportingKeepsSeq (S-490, SR-2026-12-23): when the user accepts a new version of the reporting grant, the
// sequence number of the copy stays: the server nodes refuse a report with a sequence number that is not newer.
func TestAcceptReportingKeepsSeq(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	a.grantSend = func(context.Context, *signv1.Signed) error { return nil }
	net := a.chain.Current().GetNetworkId()
	d := reportingDocOf(t, net, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth}}})
	setCopy(a, &ReportingCopy{DocumentID: d.GetId(), Hash: d.GetHash(), AcceptedMs: 5, UserID: "usr_1", Seq: 7})
	wider := reportingDocOf(t, net, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth}},
		Mcp: true})
	if err := a.acceptReporting(ctx, wider, wider.GetHash(), "usr_1", false, false); err != nil {
		t.Fatal(err)
	}
	a.mu.RLock()
	cp := a.state.Reporting
	a.mu.RUnlock()
	if cp == nil || cp.Hash == nil || string(cp.Hash) != string(wider.GetHash()) || cp.Seq != 7 {
		t.Fatalf("the new copy: %+v, want the new version with the sequence number 7", cp)
	}
}

// TestReportingNarrowerAccepted (S-517, SR-2026-12-23): the state has the acceptance of a narrower version, and the
// agent has the copy of the old one (it stopped between the two): the agent takes the narrower version, without a new
// record. Before, the copy stayed at the old version, and the server nodes refused all its reports.
func TestReportingNarrowerAccepted(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	a.grantSend = func(context.Context, *signv1.Signed) error { t.Error("a second record of the acceptance"); return nil }
	net := a.chain.Current().GetNetworkId()
	old := reportingDocOf(t, net, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth}},
		Mcp: true})
	raw, _ := proto.Marshal(old.GetReporting())
	setCopy(a, &ReportingCopy{DocumentID: old.GetId(), Hash: old.GetHash(), Content: raw, AcceptedMs: 5, UserID: "usr_1",
		Seq: 7})
	narrow := reportingDocOf(t, net, &signv1.ReportingGrant{Classes: []*signv1.ReportingClass{{Name: consent.ClassHealth}}})
	a.syncReporting(ctx, []*apiv1.DeviceGrant{{Document: narrow, AcceptedMs: 9}}, "usr_1")
	if cp := a.reportingCopyState(); string(cp.Hash) != string(narrow.GetHash()) || cp.Seq != 7 || cp.NarrowedMs == 0 {
		t.Fatalf("the copy: %+v, want the narrower version", cp)
	}
}
