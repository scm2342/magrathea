package gui

// The page "Documents" (release 0.35, plan 47 steps a and b, ADR-0077): the documents of this device and its user
// (read, accept, withdraw), and for the reading roles the documents of the network (publish, required, retire,
// "enforce now", who accepted, the export for an auditor). The text is a text node: never HTML, no link.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/ids"
)

// documentsPage is the data of the page.
type documentsPage struct {
	Own    []ownDocument
	Admin  bool
	Admins []*apiv1.DocumentSummary
	One    *documentView // GET /documents/{id}
	// AttachSlots are the numbers of the file fields of the form "Publish a document" (1 to 4, plan 60 §4).
	AttachSlots []int
}

type ownDocument struct {
	ID, Type, Title, State string
	Waiting                bool
	Grant                  bool // plan 65 §6: a grant of this device (the debug grant, a device grant): the page of the grants
}

type documentView struct {
	Doc      *apiv1.Document
	Hash     string
	Accepted bool
	Status   *apiv1.GetDocumentStatusResponse
	Older    bool           // the page shows an older version (only the readers of the network)
	Current  uint32         // then the current version
	Keys     []backupKeyRow // a backup-key document: the recipients with a holder (consent backup-key show)
	// Attachments are the attachments of the current version, each as the agent of this device checked it (plan 60
	// §3.4, §5); OlderAttachments is the number of attachments of an older version (not checked, not shown).
	Attachments      []attachmentView
	OlderAttachments int
}

// attachmentView is an attachment of a document: only the answer of the check of the agent, or the reason why the
// page does not show it (plan 60 §3.4: never the bytes of the node).
type attachmentView struct {
	N     int
	Check *localv1.CheckAttachmentResponse // nil: Error
	Error string
}

// Kind is "root CA" or "intermediate CA".
func (a attachmentView) Kind() string {
	if a.Check.GetSelfSigned() {
		return "root CA"
	}
	return "intermediate CA"
}

// Valid is the validity of the certificate (local dates, as the other times of the pages).
func (a attachmentView) Valid() string {
	return time.UnixMilli(a.Check.GetNotBeforeMs()).Local().Format(time.DateOnly) + " to " +
		time.UnixMilli(a.Check.GetNotAfterMs()).Local().Format(time.DateOnly)
}

// Names are the permitted web sites; Addresses the permitted addresses ("none": all excluded).
func (a attachmentView) Names() string { return strings.Join(a.Check.GetPermittedNames(), ", ") }

func (a attachmentView) Addresses() string {
	if len(a.Check.GetPermittedAddresses()) == 0 {
		return "none"
	}
	return strings.Join(a.Check.GetPermittedAddresses(), ", ")
}

// backupKeyRow is a recipient of the backups with its holder and the challenge (only an age armor).
type backupKeyRow struct {
	Recipient, Holder, State, Challenge string
	NoArmor                             bool // the challenge is not an age armor: not shown
}

func (s *Server) documentRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /documents", s.documentsList)
	mux.HandleFunc("GET /documents/{id}", s.documentOne)
	mux.HandleFunc("POST /documents/{id}/accept", s.documentConsent(false))
	mux.HandleFunc("POST /documents/{id}/withdraw", s.documentConsent(true))
	mux.HandleFunc("POST /documents", s.documentPut)
	mux.HandleFunc("POST /documents/{id}/required", s.documentRequired)
	mux.HandleFunc("POST /documents/{id}/retire", s.documentOp("Retire", "Retire the document", func(id string) *raftv1.Operation {
		return admin.Op(&raftv1.RetireDocument{DocumentId: id})
	}))
	mux.HandleFunc("POST /documents/{id}/enforce", s.documentOp("Enforce now", "Enforce now", func(id string) *raftv1.Operation {
		return admin.Op(&raftv1.EnforceDocument{DocumentId: id})
	}))
	mux.HandleFunc("GET /documents/{id}/export", s.documentExport)
	mux.HandleFunc("GET /documents/{id}/attachments/{n}", s.documentAttachment) // plan 60 §5: the download
	mux.HandleFunc("POST /documents/{id}/confirm", s.reviewConfirm)             // release 0.40 (plan 47 §7.2)
	mux.HandleFunc("POST /documents/{id}/attest", s.backupKeyAttest)            // plan 55 §6 (consent backup-key attest)
}

// ownState is the state of a document of the user in words.
func ownState(d *apiv1.WaitingDocument, now time.Time) string {
	switch {
	case d.GetAcceptedMs() > 0:
		return "accepted " + time.UnixMilli(d.GetAcceptedMs()).Local().Format(time.DateOnly)
	case d.GetRestricted():
		return "restricted: accept it"
	case d.GetDeadlineMs() > 0 && time.UnixMilli(d.GetDeadlineMs()).Before(now):
		return "accept it now"
	case d.GetDeadlineMs() > 0:
		return "accept before " + time.UnixMilli(d.GetDeadlineMs()).Local().Format("2006-01-02 15:04")
	}
	return "not accepted (optional)"
}

func (s *Server) documentsList(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "documents", "Documents")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/documents", http.StatusSeeOther)
		return
	}
	p := &documentsPage{Admin: canRead(d.Who.GetRoles())}
	for i := range consent.MaxAttachments {
		p.AttachSlots = append(p.AttachSlots, i+1)
	}
	err := s.do(r, func(ctx context.Context) error {
		own, err := s.b.OwnDocuments(ctx)
		if err != nil {
			return err
		}
		for _, o := range own {
			p.Own = append(p.Own, ownDocument{ID: o.GetDocumentId(), Type: o.GetType(), Title: o.GetTitle(),
				State: ownState(o, s.o.Now()), Waiting: o.GetAcceptedMs() == 0,
				Grant: o.GetType() == consent.TypeDebugGrant || o.GetType() == consent.TypeReporting ||
					slices.Contains(consent.DeviceGrantTypes, o.GetType())})
		}
		if p.Admin {
			p.Admins, err = s.b.Documents(ctx, true)
		}
		return err
	})
	if err != nil {
		d.Error = addErr(d.Error, "", err)
	}
	d.Page = p
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "documents", d, http.StatusOK)
}

func (s *Server) documentOne(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "documents", "Document")
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/documents", http.StatusSeeOther)
		return
	}
	id := r.PathValue("id")
	p := &documentsPage{Admin: canRead(d.Who.GetRoles()), One: &documentView{}}
	err := s.do(r, func(ctx context.Context) error {
		doc, err := s.b.Document(ctx, id, nil)
		if err != nil {
			return err
		}
		p.One.Doc, p.One.Hash = doc, hex.EncodeToString(doc.GetHash())
		own, err := s.b.OwnDocuments(ctx)
		if err != nil {
			return err
		}
		p.One.Accepted = slices.ContainsFunc(own, func(o *apiv1.WaitingDocument) bool {
			return o.GetDocumentId() == id && o.GetAcceptedMs() > 0
		})
		if p.Admin {
			// An older version with its records (admin consent show -version; plan 55 §6).
			v, _ := strconv.ParseUint(r.URL.Query().Get("version"), 10, 32)
			if v == uint64(doc.GetVersion()) {
				v = 0
			}
			if doc.GetType() == consent.TypeBackupKey {
				st, err := s.b.BackupStatus(ctx)
				if err != nil {
					return err
				}
				p.One.Keys = backupKeyRows(st.GetKeys())
			}
			if p.One.Status, err = s.b.DocumentStatus(ctx, id, uint32(v)); err == nil && v != 0 {
				p.One.Older, p.One.Current = true, doc.GetVersion()
				p.One.Doc, p.One.Hash = p.One.Status.GetDocument(), hex.EncodeToString(p.One.Status.GetDocument().GetHash())
			}
		}
		if err != nil {
			return err
		}
		if p.One.Older { // the voters sign only the current versions (plan 60 §3.4)
			p.One.OlderAttachments = len(p.One.Doc.GetAttachments())
			return nil
		}
		p.One.Attachments = s.checkAttachments(ctx, doc)
		return nil
	})
	if err != nil {
		fail(w, r, "/documents", "Document: "+errText(err))
		return
	}
	d.Page = p
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "documents", d, http.StatusOK)
}

// checkAttachments asks the agent of this device for each attachment of the document (plan 60 §3.4). A refusal is
// the message of the attachment, not of the page.
func (s *Server) checkAttachments(ctx context.Context, doc *apiv1.Document) []attachmentView {
	var out []attachmentView
	for i := range doc.GetAttachments() {
		a, err := s.b.CheckAttachment(ctx, doc, i)
		if err != nil {
			out = append(out, attachmentView{N: i + 1, Error: errText(err)})
			continue
		}
		out = append(out, attachmentView{N: i + 1, Check: a})
	}
	return out
}

// documentAttachment is the download of an attachment (plan 60 §5): the agent checks it again, and the answer is
// its PEM as a file (Content-Disposition attachment, application/octet-stream, nosniff: the browser does not open
// an import dialog). The hash names the version that the page showed. No download when the check fails or when the
// platform does not enforce the limits of the certificate (§5.1).
func (s *Server) documentAttachment(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	back := "/documents/" + id
	n, _ := strconv.Atoi(r.PathValue("n"))
	var a *localv1.CheckAttachmentResponse
	err := s.do(r, func(ctx context.Context) error {
		doc, err := s.b.Document(ctx, id, nil)
		if err != nil {
			return err
		}
		if r.URL.Query().Get("hash") != hex.EncodeToString(doc.GetHash()) {
			return errorString("the document changed since you read it: read the new version")
		}
		if n < 1 || n > len(doc.GetAttachments()) {
			return fmt.Errorf("the document has %d attachments", len(doc.GetAttachments()))
		}
		a, err = s.b.CheckAttachment(ctx, doc, n-1)
		return err
	})
	switch {
	case err != nil:
		fail(w, r, back, "Save the certificate: "+errText(err))
	case !a.GetSavePermitted():
		fail(w, r, back, "Save the certificate: "+a.GetSaveRefusal())
	case len(a.GetPem()) == 0:
		fail(w, r, back, "Save the certificate: the agent gave no certificate")
	default:
		w.Header().Set("X-Content-Type-Options", "nosniff")
		s.attachment(w, r, back, attachmentFileName(a.GetFileName()), a.GetPem())
	}
}

// attachmentFileName keeps only letters, digits, ".", "-" and "_" of the file name of the agent (the header).
func attachmentFileName(name string) string {
	name = strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_", c) {
			return c
		}
		return '_'
	}, name)
	if strings.Trim(name, "._") == "" {
		return "ca-certificate.crt"
	}
	return name
}

// formAttachments reads the files of the form "Publish a document" (plan 60 §4): the fields attach_1 to attach_4,
// each with its label attach_label_N; an empty field is no attachment.
func formAttachments(r *http.Request) ([]*signv1.Attachment, error) {
	if r.MultipartForm == nil {
		return nil, nil
	}
	var out []*signv1.Attachment
	for i := 1; i <= consent.MaxAttachments; i++ {
		f, h, err := r.FormFile(fmt.Sprintf("attach_%d", i))
		if errors.Is(err, http.ErrMissingFile) {
			continue
		}
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(f, maxAttachmentFile+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		if len(b) == 0 && h.Filename == "" {
			continue
		}
		if len(b) > maxAttachmentFile {
			return nil, fmt.Errorf("%s: more than %d KiB", h.Filename, maxAttachmentFile>>10)
		}
		a, err := admin.ReadAttachment(consent.AttachmentCACertificate, b,
			strings.TrimSpace(r.PostFormValue(fmt.Sprintf("attach_label_%d", i))))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", h.Filename, err)
		}
		out = append(out, a)
	}
	return out, nil
}

// The limits of the form "Publish a document": a file of an attachment (a PEM certificate), and the whole form.
const (
	maxAttachmentFile = 64 << 10
	maxDocumentForm   = 1 << 20
)

// documentConsent accepts the version that the page showed (its hash in the form), or withdraws.
func (s *Server) documentConsent(withdraw bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		back := "/documents/" + id
		err := s.do(r, func(ctx context.Context) error {
			doc, err := s.b.Document(ctx, id, nil)
			if err != nil {
				return err
			}
			if doc.GetKind() == consent.KindGrant { // S-495: each device accepts a grant, not the user path
				return errorString("this is a grant: accept or withdraw it in the grants of this device")
			}
			if !withdraw && r.PostFormValue("hash") != hex.EncodeToString(doc.GetHash()) {
				return errorString("the document changed since you read it: read the new version")
			}
			return s.b.Consent(ctx, id, doc.GetHash(), withdraw)
		})
		if err != nil {
			fail(w, r, back, errText(err))
			return
		}
		if withdraw {
			redirect(w, r, back, "Withdrawn.")
		} else {
			redirect(w, r, back, "Accepted. A restricted device renews its certificate in the next minutes.")
		}
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

// days reads a number of days of a form field ("" or 0: def).
func days(v string, def time.Duration) (int64, error) {
	if strings.TrimSpace(v) == "" {
		return def.Milliseconds(), nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0, errorString("a number of days")
	}
	return int64(n) * 24 * time.Hour.Milliseconds(), nil
}

func (s *Server) documentPut(w http.ResponseWriter, r *http.Request) {
	const back = "/documents"
	r.Body = http.MaxBytesReader(w, r.Body, maxDocumentForm)
	if err := r.ParseMultipartForm(maxDocumentForm); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		fail(w, r, back, "Publish a document: "+errText(err))
		return
	}
	atts, err := formAttachments(r)
	if err != nil {
		fail(w, r, back, "The attachment: "+errText(err)+"; nothing changed.")
		return
	}
	noAtts := r.PostFormValue("no_attachments") != ""
	if noAtts && len(atts) > 0 {
		fail(w, r, back, "The attachment: a file and \"No attachments\"; nothing changed.")
		return
	}
	id := strings.TrimSpace(r.PostFormValue("id"))
	if id == "" {
		var err error
		if id, err = ids.New(ids.Document, s.o.Now()); err != nil {
			fail(w, r, back, errText(err))
			return
		}
	}
	grace, err := days(r.PostFormValue("grace"), consent.DefaultGrace)
	if err != nil {
		fail(w, r, back, "The grace period: "+errText(err))
		return
	}
	valid, err := days(r.PostFormValue("valid"), 0)
	if err != nil {
		fail(w, r, back, "The validity: "+errText(err))
		return
	}
	text := strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n") // a text area sends CR LF
	target := strings.TrimSpace(r.PostFormValue("target"))
	if target == "" {
		target = "network"
	}
	display, err := days(r.PostFormValue("display"), 0)
	if err != nil {
		fail(w, r, back, "The end of display: "+errText(err))
		return
	}
	op := &raftv1.PutDocument{DocumentId: id, Type: r.PostFormValue("type"), Title: strings.TrimSpace(r.PostFormValue("title")),
		Text: text, Target: target, Required: r.PostFormValue("required") != "", GraceMs: grace, AcceptValidMs: valid,
		Attachments: atts}
	if display > 0 {
		op.DisplayUntilMs = s.o.Now().UnixMilli() + display
	}
	limits, err := grantLimits(r)
	if err != nil {
		fail(w, r, back, "The limits of the debug grant: "+errText(err))
		return
	}
	if op.GetType() == consent.TypeDebugGrant {
		op.DebugGrant = limits.grant(nil)
	}
	reporting, set, err := reportingForm(r, limits)
	if err != nil {
		fail(w, r, back, "The settings of the reporting grant: "+errText(err))
		return
	}
	if op.GetType() == consent.TypeReporting {
		op.Reporting = reporting
	}
	if strings.TrimSpace(r.PostFormValue("id")) != "" { // S-115: the next version keeps the settings of the document
		var cur *apiv1.Document
		if err := s.do(r, func(ctx context.Context) (err error) { cur, err = s.b.Document(ctx, id, nil); return err }); err != nil {
			fail(w, r, back, "Publish a document: "+errText(err))
			return
		}
		op.Type, op.Target, op.Required, op.GraceMs, op.AcceptValidMs = cur.GetType(), cur.GetTarget(), cur.GetRequired(),
			cur.GetGraceMs(), cur.GetAcceptValidMs()
		// Release 0.40: the limits of a debug grant and the end of display stay; an empty text of a generated document
		// or a grant keeps the own text of the admin.
		if cur.GetDebugGrant() != nil { // plan 55 §6: the limits of the form change only the fields that are set
			op.DebugGrant = limits.grant(cur.GetDebugGrant())
		}
		if cur.GetReporting() != nil { // plan 65 §3.3: as the CLI, the fields that are not set stay
			op.Reporting = reporting
			set["text-file"] = text != ""
			for _, k := range []string{"type", "title", "target", "required", "grace", "display-for", "attach"} {
				set[k] = true // the code above sets them
			}
			admin.MergeDocument(op, cur, set)
		}
		if display == 0 {
			op.DisplayUntilMs = cur.GetDisplayUntilMs()
		}
		if len(atts) == 0 && !noAtts { // plan 60: the next version keeps the attachments (as the CLI)
			op.Attachments = cur.GetAttachments()
		}
		if text == "" {
			switch {
			case cur.GetReporting() != nil: // MergeDocument above
			case cur.GetGenerator() > 0 && cur.GetDebugGrant() == nil:
				op.Text = cur.GetOwnText()
			case cur.GetDebugGrant() != nil:
				op.Text = strings.TrimSuffix(strings.TrimSuffix(cur.GetText(), consent.LimitsText(cur)), "\n\n")
			}
		}
	}
	s.change(w, r, back, "Publish", "Publish a document", "A new title or text is a new version: each user accepts it again.",
		admin.Op(op))
}

// reportingForm reads the settings of a reporting grant (plan 65 §3.3) from the form "Publish a document"; set has
// the names of the flags of the CLI for the fields that the form sets (admin.MergeDocument). The fields mcp and end
// are the fields of the debug grant.
func reportingForm(r *http.Request, l debugLimits) (*signv1.ReportingGrant, map[string]bool, error) {
	g, set := &signv1.ReportingGrant{}, map[string]bool{}
	if v := strings.TrimSpace(r.PostFormValue("classes")); v != "" {
		cs, err := admin.ParseReportingClasses(v)
		if err != nil {
			return nil, nil, fmt.Errorf("the classes: %w", err)
		}
		g.Classes, set["class"] = cs, true
	}
	for _, f := range []struct {
		name, flag string
		limit      uint64
		to         func(uint64)
	}{
		{"report_interval", "report-interval", uint64(consent.MaxReportInterval / time.Minute), func(v uint64) { g.IntervalMs = int64(v) * 60000 }}, // #nosec G115 -- bounded
		{"report_size", "report-size", consent.MaxReportBytes >> 10, func(v uint64) { g.MaxReportBytes = uint32(v) << 10 }},                         // #nosec G115 -- bounded
		{"min_group", "min-group", consent.MaxMinGroup, func(v uint64) { g.MinGroup = uint32(v) }},                                                  // #nosec G115 -- bounded
	} {
		if v := strings.TrimSpace(r.PostFormValue(f.name)); v != "" {
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil || n > f.limit {
				return nil, nil, fmt.Errorf("%s: a number from 0 to %d", strings.ReplaceAll(f.name, "_", " "), f.limit)
			}
			f.to(n)
			set[f.flag] = true
		}
	}
	switch r.PostFormValue("viewers") {
	case "yes":
		g.Viewers, set["viewers"] = true, true
	case "no":
		set["viewers"] = true
	}
	switch l.mcp {
	case "yes":
		g.Mcp, set["mcp"] = true, true
	case "no":
		set["mcp"] = true
	}
	if l.endMs > 0 {
		g.EndMs, set["end"] = l.endMs, true
	}
	return g, set, nil
}

// debugLimits are the limits of a debug grant in the form "Publish a document" (plan 55 §6); a zero value or an
// empty list: not set.
type debugLimits struct {
	maxSession, pause int64
	scopes            []string
	mcp               string // "", "no" or "yes"
	// Plan 65 §5: "", "no" or "yes"; the end of the grant (0: not set).
	noSessionEnd, noUserEnd string
	endMs                   int64
}

func grantLimits(r *http.Request) (debugLimits, error) {
	var l debugLimits
	for _, f := range []struct {
		name string
		to   *int64
	}{{"max_session", &l.maxSession}, {"pause", &l.pause}} {
		if v := strings.TrimSpace(r.PostFormValue(f.name)); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return l, fmt.Errorf("%s: a duration such as 2h or 90m", strings.ReplaceAll(f.name, "_", " "))
			}
			*f.to = d.Milliseconds()
		}
	}
	_ = r.ParseForm()
	l.scopes = r.PostForm["scope"]
	l.mcp = r.PostFormValue("mcp")
	l.noSessionEnd, l.noUserEnd = r.PostFormValue("no_session_end"), r.PostFormValue("no_user_end")
	if v := strings.TrimSpace(r.PostFormValue("end")); v != "" {
		t, err := devservice.ParseUntil(v, time.Now())
		if err != nil {
			return l, errors.New("the end of the grant: a date (2027-12-31) or a time from now (90d)")
		}
		l.endMs = t.UnixMilli()
	}
	return l, nil
}

// grant returns the limits of the form over cur (nil: a new grant; the server nodes set the defaults of 0 and of an
// empty list).
func (l debugLimits) grant(cur *signv1.DebugGrant) *signv1.DebugGrant {
	g := &signv1.DebugGrant{}
	if cur != nil {
		g = &signv1.DebugGrant{MaxSessionMs: cur.GetMaxSessionMs(), Scopes: cur.GetScopes(), Mcp: cur.GetMcp(),
			PauseMs: cur.GetPauseMs(), NoSessionEnd: cur.GetNoSessionEnd(), NoUserEnd: cur.GetNoUserEnd(),
			EndMs: cur.GetEndMs()}
	}
	switch l.noSessionEnd { // plan 65 §5
	case "yes":
		g.NoSessionEnd, g.MaxSessionMs = true, 0
	case "no":
		g.NoSessionEnd = false
	}
	switch l.noUserEnd {
	case "yes":
		g.NoUserEnd, g.PauseMs = true, 0
	case "no":
		g.NoUserEnd = false
	}
	if l.endMs > 0 {
		g.EndMs = l.endMs
	}
	if l.maxSession > 0 {
		g.MaxSessionMs = l.maxSession
	}
	if l.pause > 0 {
		g.PauseMs = l.pause
	}
	if len(l.scopes) > 0 {
		g.Scopes = l.scopes
	}
	switch l.mcp {
	case "yes":
		g.Mcp = true
	case "no":
		g.Mcp = false
	}
	return g
}

func (s *Server) documentRequired(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	grace, err := days(r.PostFormValue("grace"), consent.DefaultGrace)
	if err != nil {
		fail(w, r, "/documents", "The grace period: "+errText(err))
		return
	}
	on := r.PostFormValue("required") == "on"
	title := "Not required"
	if on {
		title = "Required"
	}
	s.change(w, r, "/documents", "Apply", title, "", admin.Op(&raftv1.SetDocumentRequired{DocumentId: id, Required: on, GraceMs: grace}))
}

func (s *Server) documentOp(verb, title string, op func(string) *raftv1.Operation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.change(w, r, "/documents", verb, title, "", op(r.PathValue("id")))
	}
}

// documentExport is the JSON of the records with the signed acceptances (an auditor checks them with the keys).
func (s *Server) documentExport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var st *apiv1.GetDocumentStatusResponse
	if err := s.do(r, func(ctx context.Context) (err error) { st, err = s.b.DocumentStatus(ctx, id, 0); return err }); err != nil {
		fail(w, r, "/documents/"+id, "Export: "+errText(err))
		return
	}
	if r.URL.Query().Get("format") == "csv" { // as admin consent export -format csv
		var buf bytes.Buffer
		if err := admin.ConsentCSV(&buf, st); err != nil {
			fail(w, r, "/documents/"+id, "Export: "+errText(err))
			return
		}
		s.attachment(w, r, "/documents/"+id, "magrathea-consent-"+id+".csv", buf.Bytes())
		return
	}
	b, err := protojson.MarshalOptions{Multiline: true}.Marshal(st)
	if err != nil {
		fail(w, r, "/documents/"+id, "Export: "+errText(err))
		return
	}
	s.attachment(w, r, "/documents/"+id, "magrathea-consent-"+id+".json", b)
}

// reviewConfirm confirms the entry of a user of the access review for the current period (operation 94, high, only
// owners): the hash of the version that the page showed, and the roles of the user now.
func (s *Server) reviewConfirm(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	back := "/documents/" + id
	hash, err := hex.DecodeString(r.PostFormValue("hash"))
	login := r.PostFormValue("login")
	if err != nil || login == "" {
		fail(w, r, back, "Confirm: the login of a user; nothing changed.")
		return
	}
	var users []*apiv1.User
	if err := s.do(r, func(ctx context.Context) (err error) { users, err = s.b.Users(ctx); return err }); err != nil {
		fail(w, r, back, "Confirm: "+errText(err))
		return
	}
	i := slices.IndexFunc(users, func(u *apiv1.User) bool { return u.GetLogin() == login })
	if i < 0 {
		fail(w, r, back, "Confirm: no user "+login+"; nothing changed.")
		return
	}
	roles := slices.Sorted(slices.Values(users[i].GetRoles()))
	s.change(w, r, back, "Confirm", "Confirm the access of "+login+" ("+strings.Join(roles, ", ")+")",
		"For the current period of the access review; without it, the roles lapse after the period.",
		admin.Op(&raftv1.ConfirmAccessEntry{DocumentId: id, Hash: hash, UserId: users[i].GetId(), Roles: roles}))
}

func backupKeyRows(keys []*apiv1.BackupKeyState) []backupKeyRow {
	var out []backupKeyRow
	for _, k := range keys {
		row := backupKeyRow{Recipient: k.GetRecipient(), Holder: k.GetHolder(), State: "not attested"}
		if ms := k.GetAttestedMs(); ms > 0 {
			row.State = "attested " + time.UnixMilli(ms).Local().Format(time.DateOnly)
		}
		if k.GetDue() {
			row.State += ", due"
		}
		if ch := k.GetChallenge(); len(ch) > 0 {
			if admin.AgeArmor(ch) {
				row.Challenge = strings.TrimSpace(string(ch))
			} else {
				row.NoArmor = true
			}
		}
		out = append(out, row)
	}
	return out
}

// backupKeyAttest attests the code that age -d printed for a recipient (consent backup-key attest; medium: the
// step-up and the review).
func (s *Server) backupKeyAttest(w http.ResponseWriter, r *http.Request) {
	back := "/documents/" + r.PathValue("id")
	recipient := strings.TrimSpace(r.PostFormValue("recipient"))
	code := strings.ToUpper(strings.TrimSpace(r.PostFormValue("code")))
	if recipient == "" || code == "" {
		fail(w, r, back, "Attest: the recipient and the code that age -d printed; nothing changed.")
		return
	}
	s.change(w, r, back, "Attest", "Attest the backup key "+recipient, "The code proves that the holder has the key.",
		admin.Op(&raftv1.AttestBackupKey{Recipient: recipient, Code: code}))
}
