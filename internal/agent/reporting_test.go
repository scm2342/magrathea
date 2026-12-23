package agent

import (
	"testing"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// reportingDoc is a reporting grant of the network net_1 with the limits g and a valid hash.
func reportingDoc(t *testing.T, g *signv1.ReportingGrant) *apiv1.Document {
	t.Helper()
	n, err := consent.NormalizeReporting(g)
	if err != nil {
		t.Fatal(err)
	}
	d := &apiv1.Document{Id: "doc_r", Type: consent.TypeReporting, Kind: consent.KindGrant, Title: "Diagnosis",
		Target: n.GetTarget(), Version: 1, Generator: consent.ReportingGenerator, Reporting: n,
		Text: consent.ReportingGrantText("", n)}
	d.Hash = consent.DocumentHash("net_1", d)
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

func setCopy(a *Agent, cp *ReportingCopy) {
	c := *cp
	a.mu.Lock()
	a.state.Reporting = &c
	a.mu.Unlock()
}
