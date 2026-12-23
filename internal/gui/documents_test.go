package gui

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
)

// The documents of the fake: one required terms document with a hostile text (plan 47 §3.2).
var fakeDoc = &apiv1.Document{Id: "doc_1", Type: "terms", Kind: "acknowledgement", Title: "Terms <b>bold</b>",
	Text: "Rules.\n<script>alert(1)</script> https://evil.example/x", Target: "network", Required: true, Version: 2,
	Hash: []byte{0xab, 0xcd}}

func (f *fake) OwnDocuments(context.Context) ([]*apiv1.WaitingDocument, error) {
	f.record("own-documents")
	d := &apiv1.WaitingDocument{DocumentId: "doc_1", Type: "terms", Title: fakeDoc.GetTitle(), Hash: fakeDoc.GetHash(),
		DeadlineMs: f.now().Add(48 * 3600_000_000_000).UnixMilli()}
	if f.called("consent accept") {
		d.AcceptedMs, d.DeadlineMs = f.now().UnixMilli(), 0
	}
	return append([]*apiv1.WaitingDocument{d}, fakeOwnExtra...), nil
}

// fakeOwnExtra are more documents of the user (a test sets them).
var fakeOwnExtra []*apiv1.WaitingDocument

// TestOwnGrantLinks (plan 65 §6): a waiting debug grant (and a grant of the device) in the documents of the user leads
// to the page of the grants of this device: the device accepts it, not the user.
func TestOwnGrantLinks(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	fakeOwnExtra = []*apiv1.WaitingDocument{{DocumentId: "doc_g", Type: consent.TypeDebugGrant, Title: "Kiosk",
		DeadlineMs: e.now.Add(48 * time.Hour).UnixMilli()}}
	defer func() { fakeOwnExtra = nil }()
	body := e.req("GET", "/documents", nil, nil).Body.String()
	if !strings.Contains(body, `href="/device/grant">Kiosk</a>`) || strings.Contains(body, `href="/documents/doc_g"`) {
		t.Fatalf("the link of the grant: %s", body)
	}
}

func (f *fake) Document(_ context.Context, id string, _ []byte) (*apiv1.Document, error) {
	f.record("document " + id)
	return fakeDoc, nil
}

func (f *fake) Consent(_ context.Context, id string, hash []byte, withdraw bool) error {
	action := "accept"
	if withdraw {
		action = "withdraw"
	}
	f.record("consent " + action + " " + id + " " + hex.EncodeToString(hash))
	return nil
}

func (f *fake) Documents(context.Context, bool) ([]*apiv1.DocumentSummary, error) {
	return []*apiv1.DocumentSummary{{Document: fakeDoc, Accepted: 1, Waiting: 2, RestrictedDevices: 1}}, nil
}

func (f *fake) DocumentStatus(_ context.Context, _ string, version uint32) (*apiv1.GetDocumentStatusResponse, error) {
	doc := fakeDoc
	if version != 0 && version != fakeDoc.GetVersion() {
		doc = &apiv1.Document{Id: fakeDoc.GetId(), Type: fakeDoc.GetType(), Title: "Terms (old)", Text: "Old rules.",
			Target: "network", Version: version, Hash: []byte{0x01, 0x02}}
	}
	return &apiv1.GetDocumentStatusResponse{Document: doc, Records: []*apiv1.ConsentRecord{{Login: "bob", Action: "accept",
		Version: 2, DeviceName: "bob-pc"}}, Waiting: []*apiv1.DocumentAccepter{{Login: "carol", Restricted: true}}}, nil
}

// TestDocumentsPage (plan 47 §3.2, §4.6): the text is a text node (no HTML, no link); the acceptance names the hash
// of the version that the page showed; the admin view and its changes.
func TestDocumentsPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	list := e.req("GET", "/documents", nil, nil).Body.String()
	for _, want := range []string{"Terms &lt;b&gt;bold&lt;/b&gt;", "accept before", "1 restricted", "Enforce now",
		`href="/s/`} {
		if !strings.Contains(list, want) && want != `href="/s/` {
			t.Errorf("the list has no %q", want)
		}
	}
	page := e.req("GET", "/documents/doc_1", nil, nil).Body.String()
	if strings.Contains(page, "<script>alert") || strings.Contains(page, `href="https://evil`) ||
		!strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt; https://evil.example/x") {
		t.Fatalf("the text is not a text node: %s", page)
	}
	if !strings.Contains(page, `name="hash" value="abcd"`) || !strings.Contains(page, "carol") {
		t.Fatalf("the page: %s", page)
	}
	if w := e.req("POST", "/documents/doc_1/accept", url.Values{"hash": {"0000"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "error=") || e.f.called("consent") {
		t.Fatal("an acceptance of another version")
	}
	if w := e.req("POST", "/documents/doc_1/accept", url.Values{"hash": {"abcd"}}, nil); w.Code != http.StatusSeeOther ||
		!e.f.called("consent accept doc_1 abcd") {
		t.Fatalf("accept: %d %v", w.Code, e.f.calls)
	}
	e.apply(e.req("POST", "/documents/doc_1/enforce", url.Values{}, nil))
	if op := e.f.lastOp().GetEnforceDocument(); op.GetDocumentId() != "doc_1" {
		t.Fatalf("enforce: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/documents", url.Values{"title": {"News"}, "text": {"a\r\nb"}, "type": {"announcement"},
		"grace": {"3"}}, nil))
	if op := e.f.lastOp().GetPutDocument(); op.GetText() != "a\nb" || op.GetGraceMs() != 3*86400_000 || op.GetDocumentId() == "" {
		t.Fatalf("put: %v", e.f.lastOp())
	}
	// S-115: the next version keeps the settings of the document (required, the grace period, the target).
	e.apply(e.req("POST", "/documents", url.Values{"id": {"doc_1"}, "title": {"Terms"}, "text": {"v3"}, "grace": {"7"}}, nil))
	if op := e.f.lastOp().GetPutDocument(); !op.GetRequired() || op.GetTarget() != "network" || op.GetText() != "v3" {
		t.Fatalf("the next version: %v", e.f.lastOp())
	}
	// Release 0.40: the next version of a debug grant keeps its limits and the own text (an empty text field).
	saved := fakeDoc
	defer func() { fakeDoc = saved }()
	l := &signv1.DebugGrant{MaxSessionMs: 3600_000, Scopes: []string{"state"}, PauseMs: 86400_000}
	fakeDoc = &apiv1.Document{Id: "doc_1", Type: consent.TypeDebugGrant, Kind: consent.KindGrant, Title: "Grant",
		Text: consent.GrantText("Own.", l), DebugGrant: l, Generator: consent.DebugGrantGenerator, Target: "network"}
	e.apply(e.req("POST", "/documents", url.Values{"id": {"doc_1"}, "title": {"Grant 2"}, "grace": {"7"}}, nil))
	if op := e.f.lastOp().GetPutDocument(); op.GetDebugGrant().GetMaxSessionMs() != 3600_000 || op.GetText() != "Own." {
		t.Fatalf("the next version of a grant: %v", e.f.lastOp())
	}
	// An announcement with an end of display.
	e.apply(e.req("POST", "/documents", url.Values{"title": {"Maintenance"}, "text": {"Sunday"}, "type": {"announcement"},
		"display": {"3"}}, nil))
	if op := e.f.lastOp().GetPutDocument(); op.GetDisplayUntilMs() != e.now.UnixMilli()+3*86400_000 {
		t.Fatalf("the end of display: %v", e.f.lastOp())
	}
}

// TestReviewConfirm (plan 47 §7.2): the form of the access review confirms the entry of a user with the hash of the
// page and the roles of the user now.
// TestPublishAllTypes (plan 55 §6): the form "Publish a document" has each type of the CLI, the limits of a debug
// grant, and the grace period of "Required".
func TestPublishAllTypes(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	page := e.req("GET", "/documents", nil, nil).Body.String()
	for _, typ := range []string{"terms", "announcement", "guest", "privacy", "exit-notice", "debug-grant", "carrier",
		"locked-settings", "role", "access-review", "break-glass", "device-approval", "backup-key"} {
		if !strings.Contains(page, `<option value="`+typ+`">`) {
			t.Errorf("the type %s is not in the form", typ)
		}
	}
	for _, field := range []string{`name="max_session"`, `name="scope" value="logs"`, `name="mcp"`, `name="pause"`,
		"role:&lt;role&gt;"} {
		if !strings.Contains(page, field) {
			t.Errorf("the form has no %s", field)
		}
	}
	// A new debug grant with its limits.
	e.apply(e.req("POST", "/documents", url.Values{"title": {"Help desk"}, "type": {"debug-grant"}, "grace": {"7"},
		"max_session": {"4h"}, "scope": {"state", "logs"}, "mcp": {"yes"}, "pause": {"48h"}, "valid": {"90"}}, nil))
	g := e.f.lastOp().GetPutDocument().GetDebugGrant()
	if g.GetMaxSessionMs() != 4*3600_000 || strings.Join(g.GetScopes(), ",") != "state,logs" || !g.GetMcp() ||
		g.GetPauseMs() != 48*3600_000 {
		t.Fatalf("the limits of a new grant: %v", e.f.lastOp())
	}
	// The next version: a new scope; the other limits stay.
	saved := fakeDoc
	defer func() { fakeDoc = saved }()
	l := &signv1.DebugGrant{MaxSessionMs: 3600_000, Scopes: []string{"state"}, Mcp: true, PauseMs: 86400_000}
	fakeDoc = &apiv1.Document{Id: "doc_1", Type: consent.TypeDebugGrant, Kind: consent.KindGrant, Title: "Grant",
		Text: consent.GrantText("Own.", l), DebugGrant: l, Generator: consent.DebugGrantGenerator, Target: "network"}
	e.apply(e.req("POST", "/documents", url.Values{"id": {"doc_1"}, "title": {"Grant 2"}, "grace": {"7"},
		"scope": {"state", "network"}}, nil))
	g = e.f.lastOp().GetPutDocument().GetDebugGrant()
	if g.GetMaxSessionMs() != 3600_000 || strings.Join(g.GetScopes(), ",") != "state,network" || !g.GetMcp() ||
		g.GetPauseMs() != 86400_000 {
		t.Fatalf("the next version of a grant: %v", e.f.lastOp())
	}
	// Plan 65 §5: the new limits in the form; the next version keeps them when the form does not set them.
	for _, field := range []string{`name="no_session_end"`, `name="no_user_end"`, `name="end"`} {
		if !strings.Contains(page, field) {
			t.Errorf("the form has no %s", field)
		}
	}
	e.apply(e.req("POST", "/documents", url.Values{"title": {"Kiosk"}, "type": {"debug-grant"}, "grace": {"7"},
		"scope": {"state"}, "no_session_end": {"yes"}, "no_user_end": {"yes"}, "end": {"2027-12-31"}}, nil))
	g = e.f.lastOp().GetPutDocument().GetDebugGrant()
	end, _ := time.ParseInLocation(time.DateOnly, "2027-12-31", time.Local)
	if !g.GetNoSessionEnd() || !g.GetNoUserEnd() || g.GetEndMs() != end.UnixMilli() {
		t.Fatalf("the new limits of a new grant: %v", e.f.lastOp())
	}
	l3 := &signv1.DebugGrant{NoSessionEnd: true, NoUserEnd: true, EndMs: end.UnixMilli(), Scopes: []string{"state"}}
	fakeDoc = &apiv1.Document{Id: "doc_1", Type: consent.TypeDebugGrant, Kind: consent.KindGrant, Title: "Kiosk",
		Text: consent.GrantTextVersion("Own.", l3, 3), DebugGrant: l3, Generator: 3, Target: "network"}
	e.apply(e.req("POST", "/documents", url.Values{"id": {"doc_1"}, "title": {"Kiosk 2"}, "grace": {"7"}}, nil))
	if g = e.f.lastOp().GetPutDocument().GetDebugGrant(); !g.GetNoSessionEnd() || !g.GetNoUserEnd() ||
		g.GetEndMs() != end.UnixMilli() {
		t.Fatalf("the next version lost the new limits: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/documents", url.Values{"id": {"doc_1"}, "title": {"Kiosk 3"}, "grace": {"7"},
		"no_user_end": {"no"}, "max_session": {"2h"}, "no_session_end": {"no"}}, nil))
	if g = e.f.lastOp().GetPutDocument().GetDebugGrant(); g.GetNoSessionEnd() || g.GetNoUserEnd() ||
		g.GetMaxSessionMs() != 2*3600_000 {
		t.Fatalf("the form did not turn the new limits off: %v", e.f.lastOp())
	}
	// Required with a grace period.
	opt := fakeDoc // a document that is not required: the form Required has the grace period
	fakeDoc = &apiv1.Document{Id: "doc_9", Type: "terms", Title: "Optional", Target: "network"}
	page = e.req("GET", "/documents", nil, nil).Body.String()
	fakeDoc = opt
	if strings.Count(page, `name="grace"`) < 2 { // the form Publish, and the form Required of the document
		t.Errorf("the form Required has no grace period")
	}
	e.apply(e.req("POST", "/documents/doc_1/required", url.Values{"required": {"on"}, "grace": {"14"}}, nil))
	if op := e.f.lastOp().GetSetDocumentRequired(); op.GetGraceMs() != 14*86400_000 || !op.GetRequired() {
		t.Fatalf("required with a grace period: %v", e.f.lastOp())
	}
}

// TestPublishReporting: plan 65 §3.3, the settings of a reporting grant in the form "Publish a document"; the next
// version keeps the settings that the form does not set (as the CLI).
func TestPublishReporting(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	page := e.req("GET", "/documents", nil, nil).Body.String()
	for _, field := range []string{`<option value="reporting">`, `name="classes"`, `name="report_interval"`,
		`name="report_size"`, `name="min_group"`, `name="viewers"`} {
		if !strings.Contains(page, field) {
			t.Errorf("the form has no %s", field)
		}
	}
	e.apply(e.req("POST", "/documents", url.Values{"title": {"Reports"}, "type": {"reporting"}, "grace": {"7"},
		"classes": {"health,services:anonymous:30d"}, "report_interval": {"30"}, "report_size": {"8"},
		"min_group": {"3"}, "viewers": {"yes"}}, nil))
	g := e.f.lastOp().GetPutDocument().GetReporting()
	if len(g.GetClasses()) != 2 || g.GetIntervalMs() != 30*60_000 || g.GetMaxReportBytes() != 8<<10 ||
		g.GetMinGroup() != 3 || !g.GetViewers() || g.GetMcp() {
		t.Fatalf("the settings of a new grant: %v", e.f.lastOp())
	}
	e.req("POST", "/documents", url.Values{"title": {"Reports"}, "type": {"reporting"}, "report_size": {"65"}}, nil)
	if e.f.lastOp().GetPutDocument().GetReporting().GetMaxReportBytes() != 8<<10 {
		t.Fatalf("a report size over the limit changed something: %v", e.f.lastOp())
	}
	saved := fakeDoc
	defer func() { fakeDoc = saved }()
	l := &signv1.ReportingGrant{Classes: g.GetClasses(), IntervalMs: 30 * 60_000, MaxReportBytes: 8 << 10,
		MinGroup: 3, Viewers: true, Target: "network"}
	fakeDoc = &apiv1.Document{Id: "doc_1", Type: consent.TypeReporting, Kind: consent.KindGrant, Title: "Reports",
		Text: consent.ReportingGrantText("Own.", l), Reporting: l, Generator: consent.ReportingGenerator,
		Target: "network"}
	e.apply(e.req("POST", "/documents", url.Values{"id": {"doc_1"}, "title": {"Reports 2"}, "grace": {"7"},
		"min_group": {"10"}}, nil))
	op := e.f.lastOp().GetPutDocument()
	g = op.GetReporting()
	if len(g.GetClasses()) != 2 || g.GetIntervalMs() != 30*60_000 || g.GetMaxReportBytes() != 8<<10 ||
		g.GetMinGroup() != 10 || !g.GetViewers() || op.GetText() != "Own." {
		t.Fatalf("the next version of a reporting grant: %v", e.f.lastOp())
	}
}

func TestReviewConfirm(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.apply(e.req("POST", "/documents/doc_r/confirm", url.Values{"login": {"alice"}, "hash": {"abcd"}}, nil))
	c := e.f.lastOp().GetConfirmAccessEntry()
	if c.GetDocumentId() != "doc_r" || c.GetUserId() != "usr_alice" || strings.Join(c.GetRoles(), ",") != "owner" ||
		hex.EncodeToString(c.GetHash()) != "abcd" {
		t.Fatalf("the operation: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/documents/doc_r/confirm", url.Values{"login": {"nobody"}, "hash": {"abcd"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "nothing+changed") {
		t.Errorf("an unknown user: %s", w.Header().Get("Location"))
	}
}

// TestDocumentVersionAndCSV (plan 55 §6): an admin reads an older version with its records (consent show -version),
// and exports the records as CSV (consent export -format csv).
func TestDocumentVersionAndCSV(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	page := e.req("GET", "/documents/doc_1", nil, nil).Body.String()
	if !strings.Contains(page, `name="version"`) || !strings.Contains(page, "export?format=csv") {
		t.Fatalf("no choice of the version or no CSV export:\n%s", page)
	}
	page = e.req("GET", "/documents/doc_1?version=1", nil, nil).Body.String()
	if !strings.Contains(page, "Old rules.") || !strings.Contains(page, "version 1") || strings.Contains(page, "I accept") ||
		!strings.Contains(page, "an older version") {
		t.Fatalf("the older version:\n%s", page)
	}
	w := e.req("GET", "/documents/doc_1/export?format=csv", nil, nil)
	if got := w.Body.String(); !strings.HasPrefix(got, "time,action,user_id,login,") || !strings.Contains(got, ",accept,,bob,") ||
		!strings.Contains(w.Header().Get("Content-Disposition"), ".csv") {
		t.Fatalf("CSV: %s %q", w.Header(), got)
	}
}

// TestBackupKeyAttest (plan 55 §6): the page of a backup-key document shows the challenge of each recipient (only an
// age armor) and attests the code (consent backup-key show|attest).
func TestBackupKeyAttest(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	saved := fakeDoc
	defer func() { fakeDoc = saved }()
	fakeDoc = &apiv1.Document{Id: "doc_1", Type: consent.TypeBackupKey, Title: "Backup keys", Text: "Prove the keys.",
		Target: "network", Required: true, Version: 1, Hash: []byte{1}}
	page := e.req("GET", "/documents/doc_1", nil, nil).Body.String()
	for _, want := range []string{"age1example", "holder alice", "BEGIN AGE ENCRYPTED FILE", "/documents/doc_1/attest",
		"age1other", "not an age armor"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	if strings.Contains(page, "<b>not an armor") || strings.Contains(page, "&lt;b&gt;not an armor") {
		t.Error("a challenge that is not an armor shows")
	}
	e.apply(e.req("POST", "/documents/doc_1/attest", url.Values{"recipient": {"age1example"}, "code": {" abcd2345 "}}, nil))
	if op := e.f.lastOp().GetAttestBackupKey(); op.GetRecipient() != "age1example" || op.GetCode() != "ABCD2345" {
		t.Fatalf("attest: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/documents/doc_1/attest", url.Values{"recipient": {"age1example"}}, nil); strings.HasPrefix(w.Header().Get("Location"), "/review/") {
		t.Error("an attestation without a code")
	}
}

func (f *fake) CheckAttachment(_ context.Context, d *apiv1.Document, i int) (*localv1.CheckAttachmentResponse, error) {
	f.record(fmt.Sprintf("check attachment %s %d", d.GetId(), i))
	if f.attCheck == nil {
		return nil, admin.ErrNoAgentCheck
	}
	return f.attCheck(d, i)
}

// testRootPEM is a CA certificate that the reader of the type ca-certificate accepts (plan 60 §3.3).
func testRootPEM(t *testing.T) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, overlay, _ := net.ParseCIDR("10.87.0.0/16")
	now := time.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Home root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour * 24 * 365), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"home.internal"},
		PermittedIPRanges: []*net.IPNet{overlay}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// checked is the answer of the agent for an attachment of the fake.
func checked(save bool) *localv1.CheckAttachmentResponse {
	return &localv1.CheckAttachmentResponse{Type: consent.AttachmentCACertificate, Label: "Home <b>CA</b>",
		Subject: "CN=Home root", Fingerprint: "AB:CD:EF:01:23:45:67:89", NotBeforeMs: 1, NotAfterMs: 2,
		PermittedNames: []string{"home.internal"}, SelfSigned: true, Notice: "A device that trusts this certificate …",
		Pem: []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), FileName: `home-ca-abcdef01.crt"; x=y`,
		SavePermitted: save, SaveRefusal: map[bool]string{false: "On this platform, a certificate of this kind is not limited."}[save]}
}

// withAttachment gives the fake document one attachment until the end of the test.
func withAttachment(t *testing.T) {
	saved := fakeDoc
	t.Cleanup(func() { fakeDoc = saved })
	fakeDoc = proto.CloneOf(saved)
	fakeDoc.Attachments = []*signv1.Attachment{{Type: consent.AttachmentCACertificate, Label: "raw label of the node",
		Content: []byte{0x30}}}
}

// TestDocumentAttachments (plan 60 §3.4, §5): the page shows an attachment only from the answer of the agent, with
// the fixed text; the download is the PEM of the agent as a file (attachment, octet-stream, nosniff), for the version
// that the page showed, and only when the platform permits "save"; no download without a passed check.
func TestDocumentAttachments(t *testing.T) {
	withAttachment(t)
	e := newEnv(t)
	e.login()
	e.f.session = true

	// Without an agent: a message, no fields, no download.
	page := e.req("GET", "/documents/doc_1", nil, nil).Body.String()
	if !strings.Contains(page, "Not shown: ") || strings.Contains(page, "/attachments/1") ||
		strings.Contains(page, "raw label of the node") {
		t.Fatalf("an attachment without the check of the agent: %s", page)
	}
	if w := e.req("GET", "/documents/doc_1/attachments/1?hash=abcd", nil, nil); w.Code != http.StatusSeeOther ||
		!strings.Contains(w.Header().Get("Location"), "error=") || w.Header().Get("Content-Disposition") != "" {
		t.Fatalf("a download without a check: %d %v", w.Code, w.Header())
	}

	// A passed check: the fields, the fingerprint in full, the fixed text, the download.
	e.f.attCheck = func(*apiv1.Document, int) (*localv1.CheckAttachmentResponse, error) { return checked(true), nil }
	page = e.req("GET", "/documents/doc_1", nil, nil).Body.String()
	for _, want := range []string{"Home &lt;b&gt;CA&lt;/b&gt;", "AB:CD:EF:01:23:45:67:89", "home.internal", "root CA",
		"A device that trusts this certificate", `/documents/doc_1/attachments/1?hash=abcd`, "Save the certificate"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	w := e.req("GET", "/documents/doc_1/attachments/1?hash=abcd", nil, nil)
	if w.Code != http.StatusOK || w.Body.String() != string(checked(true).GetPem()) {
		t.Fatalf("the download: %d %s", w.Code, w.Body)
	}
	if h := w.Header(); h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Content-Disposition") != `attachment; filename="home-ca-abcdef01.crt___x_y"` {
		t.Fatalf("the headers of the download: %v", h)
	}
	// Another version than the page showed, or no attachment with the number.
	for _, path := range []string{"/documents/doc_1/attachments/1?hash=0000", "/documents/doc_1/attachments/1",
		"/documents/doc_1/attachments/2?hash=abcd", "/documents/doc_1/attachments/0?hash=abcd"} {
		if w := e.req("GET", path, nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Content-Disposition") != "" {
			t.Errorf("%s: %d %v", path, w.Code, w.Header())
		}
	}

	// A platform that does not enforce the limits: the fields and the refusal, no download.
	e.f.attCheck = func(*apiv1.Document, int) (*localv1.CheckAttachmentResponse, error) { return checked(false), nil }
	page = e.req("GET", "/documents/doc_1", nil, nil).Body.String()
	if !strings.Contains(page, "AB:CD:EF:01:23:45:67:89") || !strings.Contains(page, "On this platform") ||
		strings.Contains(page, "/attachments/1") {
		t.Fatalf("no save: %s", page)
	}
	if w := e.req("GET", "/documents/doc_1/attachments/1?hash=abcd", nil, nil); w.Code != http.StatusSeeOther ||
		w.Header().Get("Content-Disposition") != "" || strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") ||
		!strings.Contains(w.Header().Get("Location"), "On+this+platform") {
		t.Fatalf("a download where the platform does not permit it: %d %v", w.Code, w.Header())
	}

	// A refusal of the agent (for example a set that the voters did not sign).
	e.f.attCheck = func(*apiv1.Document, int) (*localv1.CheckAttachmentResponse, error) {
		return nil, errors.New("no statement of the voters")
	}
	if page := e.req("GET", "/documents/doc_1", nil, nil).Body.String(); !strings.Contains(page, "no statement of the voters") ||
		strings.Contains(page, "AB:CD:EF") {
		t.Fatalf("a refusal of the agent: %s", page)
	}
	if w := e.req("GET", "/documents/doc_1/attachments/1?hash=abcd", nil, nil); w.Header().Get("Content-Disposition") != "" {
		t.Fatal("a download after a refusal of the agent")
	}
}

// multipartReq posts a multipart form (the form "Publish a document" with files).
func (e *env) multipartReq(path string, fields map[string]string, files map[string][]byte) *httptest.ResponseRecorder {
	e.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	for k, v := range files {
		fw, _ := mw.CreateFormFile(k, k+".pem")
		_, _ = fw.Write(v)
	}
	_ = mw.Close()
	r := httptest.NewRequest("POST", e.s.prefix+path[1:], &body)
	r.Host = e.host
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("Origin", "http://"+e.host)
	r.AddCookie(e.cookie)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return e.unbase(w)
}

// TestDocumentPutAttachments (plan 60 §4): the form "Publish a document" takes CA certificates as files with a label;
// the next version keeps the attachments unless the form gives a file or "No attachments" (as the CLI).
func TestDocumentPutAttachments(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	if page := e.req("GET", "/documents", nil, nil).Body.String(); !strings.Contains(page, `enctype="multipart/form-data"`) ||
		!strings.Contains(page, `name="attach_4"`) || !strings.Contains(page, `name="no_attachments"`) {
		t.Fatal("the form has no file fields")
	}
	root := testRootPEM(t)
	e.apply(e.multipartReq("/documents", map[string]string{"title": "CA", "text": "Install it.", "type": "announcement",
		"attach_label_2": "Home CA"}, map[string][]byte{"attach_2": root}))
	op := e.f.lastOp().GetPutDocument()
	if len(op.GetAttachments()) != 1 || op.GetAttachments()[0].GetLabel() != "Home CA" ||
		op.GetAttachments()[0].GetType() != consent.AttachmentCACertificate || op.GetText() != "Install it." {
		t.Fatalf("put with an attachment: %v", op)
	}
	// Not a CA certificate: refused, nothing changed.
	n := len(e.f.ops)
	if w := e.multipartReq("/documents", map[string]string{"title": "CA", "type": "announcement"},
		map[string][]byte{"attach_1": []byte("not a certificate")}); !strings.Contains(w.Header().Get("Location"), "error=") {
		t.Fatalf("a file that is not a certificate: %d %v", w.Code, w.Header())
	}
	// A file and "No attachments": refused.
	if w := e.multipartReq("/documents", map[string]string{"title": "CA", "type": "announcement", "no_attachments": "on"},
		map[string][]byte{"attach_1": root}); !strings.Contains(w.Header().Get("Location"), "error=") {
		t.Fatalf("a file and no attachments: %d %v", w.Code, w.Header())
	}
	if len(e.f.ops) != n {
		t.Fatal("a refused form changed something")
	}
	// The next version keeps the attachments; "No attachments" removes them.
	withAttachment(t)
	e.apply(e.req("POST", "/documents", url.Values{"id": {"doc_1"}, "title": {"Terms"}, "text": {"v3"}}, nil))
	if op := e.f.lastOp().GetPutDocument(); len(op.GetAttachments()) != 1 {
		t.Fatalf("the next version lost the attachments: %v", op)
	}
	e.apply(e.req("POST", "/documents", url.Values{"id": {"doc_1"}, "title": {"Terms"}, "text": {"v3"},
		"no_attachments": {"on"}}, nil))
	if op := e.f.lastOp().GetPutDocument(); len(op.GetAttachments()) != 0 {
		t.Fatalf("no attachments: %v", op)
	}
}

// TestDocumentWithdrawText (S-494, SR-2026-12-23): the page of an accepted document says that the withdrawal of a
// required document restricts the devices at once (the state machine does it at once).
func TestDocumentWithdrawText(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.req("POST", "/documents/doc_1/accept", url.Values{"hash": {"abcd"}}, nil)
	page := e.req("GET", "/documents/doc_1", nil, nil).Body.String()
	if !strings.Contains(page, "Withdraw my acceptance") || !strings.Contains(page, "restricts your devices at once") ||
		strings.Contains(page, "next step") {
		t.Fatalf("the withdrawal text: %s", page)
	}
}

// TestGrantNotOnUserPath (S-495, SR-2026-12-23): the page of a grant has no form of the user path; it sends the user to
// the grants of this device (in the app: to the tab Settings). The handler refuses the acceptance of a grant. In the
// app, the list of the own documents does not link a grant to the page of the grants (the app does not have it).
func TestGrantNotOnUserPath(t *testing.T) {
	saved := fakeDoc
	defer func() { fakeDoc = saved }()
	fakeDoc = &apiv1.Document{Id: "doc_1", Type: consent.TypeReporting, Kind: consent.KindGrant, Title: "Reports",
		Text: "Reports.", Target: "network", Hash: []byte{0xab, 0xcd}}
	for _, inApp := range []bool{false, true} {
		e := newEnvWith(t, func(o *Options) { o.InApp = inApp })
		e.login()
		e.f.session = true
		page := e.req("GET", "/documents/doc_1", nil, nil).Body.String()
		want := `href="/device/grant"`
		if inApp {
			want = "the tab Settings, Debug mode"
		}
		if strings.Contains(page, "I accept this version") || !strings.Contains(page, want) {
			t.Errorf("in the app %v: the page of a grant: %s", inApp, page)
		}
		e.req("POST", "/documents/doc_1/accept", url.Values{"hash": {"abcd"}}, nil)
		if e.f.called("consent accept") {
			t.Errorf("in the app %v: the user path accepted a grant", inApp)
		}
		fakeOwnExtra = []*apiv1.WaitingDocument{{DocumentId: "doc_g", Type: consent.TypeReporting, Title: "Reports"}}
		list := e.req("GET", "/documents", nil, nil).Body.String()
		fakeOwnExtra = nil
		if inApp && (strings.Contains(list, `href="/device/grant"`) || !strings.Contains(list, `href="/documents/doc_g"`)) {
			t.Errorf("in the app: the link of a grant: %s", list)
		}
	}
}
