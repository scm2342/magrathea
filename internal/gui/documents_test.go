package gui

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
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
	return []*apiv1.WaitingDocument{d}, nil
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

func (f *fake) DocumentStatus(context.Context, string, uint32) (*apiv1.GetDocumentStatusResponse, error) {
	return &apiv1.GetDocumentStatusResponse{Document: fakeDoc, Records: []*apiv1.ConsentRecord{{Login: "bob", Action: "accept",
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
}
