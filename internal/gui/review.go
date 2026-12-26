package gui

import (
	"context"
	"errors"
	"fmt"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/qrtext"
)

// addDeviceValid is the validity of an "add device" token (plans/20).
const addDeviceValid = 24 * time.Hour

// reviewLife is the time that a prepared review waits for the confirmation.
const reviewLife = 15 * time.Minute

// reviewExpired is the error after the end of reviewLife: the page of the action is the next step (GUI-19).
const reviewExpired = "The review is no longer valid (15 minutes); nothing changed. Start the action again."

// reviewBack is the page of the action of a review: back if it is set, else the page of this device.
func reviewBack(back string) string {
	if back == "" {
		return "/device"
	}
	return back
}

// review is a change after the review of the node and before the signature (plans/19, plans/29): the review page
// shows the effects; the confirmation signs (with a step-up if the risk class needs one).
type review struct {
	id, title, note string
	gen             uint64 // the session of the GUI that made it (Server.sessionGen, S-536)
	// verb is the text of the button (Apply, Remove, Cancel, …): each review names it; an own change set that needs a
	// second approver says Propose (GUI review 0.54).
	verb        string
	detail      *detail // a long value of the change: the review shows it in the body
	back        string  // the page after the review
	effects     *apiv1.Effects
	ops         []op     // the operations of a change set (an approval or a rejection): the approver reads them
	plan        []string // the changes of a network document (config plan, plan 55 §6)
	warnings    []string // more warnings than the warnings of the effects (of the plan of a document)
	noStepUp    bool     // the author rejects the own proposal: no step-up (plans/19)
	reject      bool     // a rejection: a step-up with each method, also without a passkey (F17)
	author      bool     // the user is the author of the change set (the requirement of the author, S-171)
	passkeyDone bool     // a passkey of this review did the step-up for stepUpFor
	stepUpFor   []byte   // the approval of an MCP proposal: a step-up for this change set, at each risk (F31)
	// passkeyApprove: the approval needs a passkey assertion over it (F21: the policy webauthn); pending is the
	// approval of the ceremony, assertion its result.
	passkeyApprove bool
	changeID       string
	pending        Decision
	asserted       Asserted
	assertion      *raftv1.PasskeyAssertion
	// passkeyBegin makes the approval and returns its challenge (the ceremony of the kind approve).
	passkeyBegin func(ctx context.Context) ([]byte, error)
	// eachChange: an own change set under auth.step_up.each_change (question 141): the apply makes the change set,
	// the step-up for it (password, code of the form) and then submits.
	eachChange     bool
	password, code string
	run            func(ctx context.Context) (result, error)
	created        time.Time
	done           *result // after the confirmation: the result (the join text of "add device")
	// running is the confirmation that runs or ran (GUI-09): a second POST of the review waits for it and gets its
	// answer; the change runs one time.
	running *runState
	// own: a change set of this user from the review of the GUI (not a decision on a proposal); object: the name
	// that a critical change without governance needs typed (question 581; empty: the name of the network).
	own    bool
	object string
}

// detail is a long value of a change for the review page: its heading and its text (one value per line).
type detail struct{ Title, Text string }

// runState is one run of the confirmation of a review. done closes when err and location are set.
type runState struct {
	done     chan struct{}
	err      error  // the error of the run: the review page shows it, and the review stays for a new try
	location string // after a success: the page of the result
}

// result is the result of a review: the notice, or the join text of "add device".
type result struct {
	notice   string
	joinText string
	mode     string
	joinNote string       // what the token permits (the admin tokens of release 0.16); empty: one device, 24 hours
	files    []resultFile // files to download (the certificate of an unmanaged device)
}

// resultFile is a file of a result, as text and as a download.
type resultFile struct {
	Name, Text string
	QR         template.HTML // a configuration of a WireGuard peer (.conf): its QR code
}

// addReview keeps a review; r is the request of the action: back keeps the filter of its list page (GUI-07).
func (s *Server) addReview(r *http.Request, rv *review) string {
	rv.back = keepFilter(r, rv.back)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.o.Now()
	for id, old := range s.reviews {
		if now.Sub(old.created) > reviewLife {
			delete(s.reviews, id)
		}
	}
	rv.id, rv.created, rv.gen = randomToken()[:16], now, s.sessionGen
	s.reviews[rv.id] = rv
	return rv.id
}

func (s *Server) getReview(id string) *review {
	s.mu.Lock()
	defer s.mu.Unlock()
	rv := s.reviews[id]
	if rv == nil || rv.gen != s.sessionGen || s.o.Now().Sub(rv.created) > reviewLife {
		return nil
	}
	return rv
}

// doneOf reads the result of the review under the lock.
func (s *Server) doneOf(rv *review) *result {
	s.mu.Lock()
	defer s.mu.Unlock()
	return rv.done
}

func (s *Server) dropReview(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.reviews, id)
}

// needsStepUp: the approval needs a valid step-up (the requirement of the node for the author or an approver,
// S-171; an older node: medium or higher, plans/19), with a margin, so that the step-up is still valid when the node
// applies the change set (as the TUI).
func needsStepUp(e *apiv1.Effects, who *apiv1.WhoAmIResponse, now time.Time, anyMethod, author bool) bool {
	if !admin.NeedsStepUp(e, author) {
		return false
	}
	if !anyMethod && passkeyOnly(e, who, author) && !slices.Contains(who.GetSession().GetStepUpAuth(), "webauthn") {
		return true
	}
	return time.UnixMilli(who.GetSession().GetStepUpUntilMs()).Before(now.Add(30 * time.Second))
}

// passkeyOnly: the step-up of this change must be with a passkey (the requirement passkey; an older node: critical,
// auth.step_up.critical webauthn; question 133).
func passkeyOnly(e *apiv1.Effects, who *apiv1.WhoAmIResponse, author bool) bool {
	if e.GetRequirement() != nil {
		return admin.StepUpOf(e, author) == "passkey"
	}
	return e.GetRiskClass() >= apiv1.RiskClass_RISK_CLASS_CRITICAL && who.GetStepUpCritical() == "webauthn"
}

type reviewPage struct {
	ID, Title, Note string
	Risk            string
	Lines           []string
	Warnings        []string // the warnings of the effects, apart from the effects (finding 9)
	Ops             []op
	Plan            []string // the changes of a network document (config plan)
	Detail          *detail  // a long value of the change (the recipients of the backups)
	Verb            string   // the text of the button: the verb of the review, Propose for a proposal (finding 7)
	Danger          bool     // a removal, a revocation, a rejection, or the risk high or critical: the button is red
	StepUp          bool
	PasskeyOnly     bool   // the step-up only with a passkey (question 133)
	ForChange       bool   // the step-up is for this change set (an MCP proposal, F31)
	PasskeyApprove  bool   // the approval needs a passkey (F21)
	Typed           string // the name to type: a critical change without a second approver and a step-up (question 581)
	Done            *doneView
	Back            string // the page of the action: the form carries it, for the error after the end of the review
}

type doneView struct {
	Notice, JoinText, Mode string
	JoinNote               string // what the token permits (default: one device, 24 hours)
	Files                  []resultFile
	Back                   string
	QR                     template.HTML
}

func (s *Server) addDevicePost(w http.ResponseWriter, r *http.Request) {
	var effects *apiv1.Effects
	var mode string
	var create func(context.Context) (string, error)
	var login string
	err := s.do(r, func(ctx context.Context) (err error) {
		who, err := s.b.WhoAmI(ctx)
		if err != nil || who.GetSession() == nil {
			return errNoLogin
		}
		login = who.GetLogin()
		effects, mode, create, err = s.b.PrepareAddDevice(ctx, addDeviceValid)
		return err
	})
	if err == errNoLogin {
		http.Redirect(w, r, "/login?next=/device", http.StatusSeeOther)
		return
	}
	if err != nil {
		fail(w, r, "/device", "Add a device: "+errText(err))
		return
	}
	note := "The new device is active at once (mode auto)."
	if mode == "approval" {
		note = "The new device waits until an admin approves it (mode approval)."
	}
	id := s.addReview(r, &review{
		title: "Add a device: a token for one new device of " + login + ", valid 24 hours", verb: "Create", note: note,
		back: "/device", effects: effects,
		run: func(ctx context.Context) (result, error) {
			text, err := create(ctx)
			return result{joinText: text, mode: mode}, err
		},
	})
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

func (s *Server) reviewPage(w http.ResponseWriter, r *http.Request) {
	rv := s.getReview(r.PathValue("id"))
	if rv == nil {
		fail(w, r, safeNext(r.URL.Query().Get("back")), reviewExpired)
		return
	}
	s.mu.Lock()
	st, done := rv.running, rv.done
	s.mu.Unlock()
	if st != nil && done == nil {
		select {
		case <-st.done: // a confirmed change: its result, not the review again (GUI-09)
			http.Redirect(w, r, st.location, http.StatusSeeOther)
			return
		default:
		}
	}
	d := s.base(r, "review", rv.title)
	s.renderReview(w, r, d, rv, http.StatusOK)
}

func (s *Server) renderReview(w http.ResponseWriter, r *http.Request, d *pageData, rv *review, status int) {
	p := &reviewPage{ID: rv.id, Title: rv.title, Note: rv.note, Risk: admin.RiskName(rv.effects),
		StepUp: !rv.passkeyApprove && (rv.eachChange || rv.stepUpFor != nil ||
			!rv.noStepUp && needsStepUp(rv.effects, d.Who, s.o.Now(), rv.reject, rv.author)),
		ForChange: rv.stepUpFor != nil || rv.eachChange, PasskeyApprove: rv.passkeyApprove,
		PasskeyOnly: !rv.reject && passkeyOnly(rv.effects, d.Who, rv.author)}
	p.Lines, p.Warnings = reviewLines(rv.effects)
	p.Warnings = append(p.Warnings, rv.warnings...)
	p.Ops, p.Plan, p.Detail, p.Back = rv.ops, rv.plan, rv.detail, reviewBack(rv.back)
	p.Verb, p.Danger = verbOf(rv)
	p.Typed = s.typedName(rv, d.Who)
	if done := s.doneOf(rv); done != nil {
		dv := &doneView{Notice: done.notice, JoinText: done.joinText, Mode: done.mode, JoinNote: done.joinNote,
			Back: reviewBack(rv.back), Files: slices.Clone(done.files)}
		if dv.JoinText != "" {
			svg, err := qrSVG(dv.JoinText)
			if err != nil {
				d.Error = addErr(d.Error, "QR code", err)
			}
			dv.QR = svg
		}
		for i, f := range dv.Files {
			if strings.HasSuffix(f.Name, ".conf") { // a WireGuard peer (plan 58): the app scans the code
				svg, err := qrSVG(f.Text)
				if err != nil {
					d.Error = addErr(d.Error, "QR code", err)
				}
				dv.Files[i].QR = svg
			}
		}
		p.Done = dv
	}
	d.Page = p
	s.withBadge(r, d)
	s.pages.renderStatus(w, r, "review", d, status)
}

func (s *Server) reviewPost(w http.ResponseWriter, r *http.Request) {
	rv := s.getReview(r.PathValue("id"))
	if rv == nil {
		fail(w, r, safeNext(r.PostFormValue("back")), reviewExpired)
		return
	}
	// GUI-09: one confirmation of a review runs at a time, and a confirmed review does not run again. A second POST
	// (a double click, "Cancel" while the change runs) waits for the run and gets its answer.
	s.mu.Lock()
	st := rv.running
	if st == nil && rv.done == nil && r.PostFormValue("action") == "apply" {
		rv.running = &runState{done: make(chan struct{})}
	}
	s.mu.Unlock()
	if st != nil {
		select {
		case <-st.done:
		case <-r.Context().Done():
			return
		}
		if st.err != nil {
			d := s.base(r, "review", rv.title)
			d.Error = joinErr(d.Error, errText(st.err))
			s.renderReview(w, r, d, rv, http.StatusConflict)
			return
		}
		http.Redirect(w, r, st.location, http.StatusSeeOther)
		return
	}
	if s.doneOf(rv) != nil {
		fail(w, r, safeNext(r.PostFormValue("back")), reviewExpired)
		return
	}
	if r.PostFormValue("action") != "apply" {
		s.dropReview(rv.id)
		inform(w, r, reviewBack(rv.back), "Cancelled; nothing changed.")
		return
	}
	var res result
	err := s.do(r, func(ctx context.Context) error {
		who, err := s.b.WhoAmI(ctx)
		if err != nil {
			return err
		}
		s.mu.Lock()
		asserted := rv.assertion != nil
		s.mu.Unlock()
		if name := s.typedName(rv, who); name != "" && strings.TrimSpace(r.PostFormValue("confirm")) != name {
			return fmt.Errorf("Type the name %s to confirm this critical change; nothing changed", name) //nolint:staticcheck // a text for the page
		}
		if rv.passkeyApprove {
			// F21: the passkey assertion over the approval is its step-up; the password form is not on the page.
			if !asserted {
				return errors.New("this approval needs a passkey: \"Approve with a passkey\"")
			}
		} else if rv.eachChange {
			// Question 141: the step-up is for the change set; run makes it (the hash exists after the signature).
			s.mu.Lock()
			rv.password, rv.code = r.PostFormValue("password"), r.PostFormValue("code")
			s.mu.Unlock()
		} else if rv.stepUpFor != nil && rv.passkeyDone {
			// The passkey of this review did the step-up for the change set (webauthnFinish).
		} else if rv.stepUpFor != nil || !rv.noStepUp && needsStepUp(rv.effects, who, s.o.Now(), rv.reject, rv.author) {
			if !rv.reject && passkeyOnly(rv.effects, who, rv.author) {
				return errors.New("this critical change needs a step-up with a passkey: the button \"Passkey, then …\"")
			}
			if err := s.b.StepUpFor(ctx, rv.stepUpFor, r.PostFormValue("password"), r.PostFormValue("code")); err != nil {
				return fmt.Errorf("step-up: %w", err)
			}
			if s.o.OnLogin != nil {
				if err := s.o.OnLogin(); err != nil {
					return err
				}
			}
		}
		res, err = rv.run(ctx)
		return err
	})
	s.mu.Lock()
	st = rv.running
	if err != nil {
		st.err = err
		rv.running = nil // a new try (for example with the right code) runs again
	} else if res.joinText != "" || len(res.files) > 0 {
		st.location, rv.done = "/review/"+rv.id, &res
	} else {
		// The review stays until the end of its life, so that a late second POST gets this answer and not "no
		// longer valid" (GUI-09); the page of the review then goes to the result too.
		st.location = keepFilter(r, rv.back)
		if res.notice != "" {
			st.location = withQuery(st.location, "notice="+urlQuery(res.notice))
		}
	}
	close(st.done)
	s.mu.Unlock()
	if err != nil {
		d := s.base(r, "review", rv.title)
		d.Error = joinErr(d.Error, errText(err))
		s.renderReview(w, r, d, rv, http.StatusConflict)
		return
	}
	http.Redirect(w, r, st.location, http.StatusSeeOther)
}

// joinFile gives the join text of "add device" as a file (mode of the browser download).
func (s *Server) joinFile(w http.ResponseWriter, r *http.Request) {
	rv := s.getReview(r.PathValue("id"))
	var done *result
	if rv != nil {
		done = s.doneOf(rv)
	}
	if done == nil || done.joinText == "" {
		http.NotFound(w, r)
		return
	}
	name := "add-device-" + s.o.Now().Format("20060102-150405") + ".mgjoin"
	if done.joinNote != "" {
		name = "join-" + s.o.Now().Format("20060102-150405") + ".mgjoin"
	}
	s.attachment(w, r, "/review/"+r.PathValue("id"), name, []byte(done.joinText+"\n"))
}

// attachment sends a download: to the browser as an attachment, or with Options.Save to the app (plan 46 §3.7: the
// bytes do not go through a URL); then back to the page with a notice. back is the page of the download.
func (s *Server) attachment(w http.ResponseWriter, r *http.Request, back, name string, data []byte) {
	const mime = "application/octet-stream"
	if s.o.Save != nil {
		if err := s.o.Save(name, mime, data); err != nil {
			fail(w, r, back, "Save "+name+": "+errText(err))
			return
		}
		redirect(w, r, back, "Choose where to save "+name+".")
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

// qrSVG renders the text as a QR code in SVG (qrtext.SVG).
func qrSVG(text string) (template.HTML, error) {
	svg, err := qrtext.SVG(text)
	return template.HTML(svg), err // #nosec: made from the modules, no input in the markup
}

// resultFileDownload serves a file of a result (GET /review/{id}/file/{name}).
func (s *Server) resultFileDownload(w http.ResponseWriter, r *http.Request) {
	rv := s.getReview(r.PathValue("id"))
	var done *result
	if rv != nil {
		done = s.doneOf(rv)
	}
	if done != nil {
		for _, f := range done.files {
			if f.Name == r.PathValue("name") {
				s.attachment(w, r, "/review/"+r.PathValue("id"), f.Name, []byte(f.Text))
				return
			}
		}
	}
	http.NotFound(w, r)
}

// reviewLines are the lines of the effects without the risk class and without the warnings (ReviewLines puts them
// last); the warnings apart, with their lines.
func reviewLines(e *apiv1.Effects) (lines, warnings []string) {
	all := admin.ReviewLines(e)
	for _, l := range all[1 : len(all)-len(e.GetWarnings())] {
		lines = append(lines, strings.TrimSpace(l))
	}
	for _, w := range e.GetWarnings() { // the gallery review M7: the local time, as on each page
		warnings = append(warnings, admin.LocalReviewTimes(w, time.Local))
	}
	return lines, warnings
}

// dangerVerbs are the verbs of a removal or of a step without a way back: their button is red at each risk.
var dangerVerbs = map[string]bool{"Reject": true, "Revoke": true, "Remove": true, "Deny": true, "Delete": true,
	"Disable": true, "Suspend": true, "Detach": true, "Roll back": true, "Unpublish": true, "Drop": true,
	"Unlink": true, "Continue anyway": true, "Enable at once": true}

// verbOf is the text of the button of a review and whether it is red (GUI review 0.54): the verb of the review; an
// own change set that needs a second approver (the owner rule, the approval requirements) only becomes a proposal:
// Propose. Red: a danger verb, or the risk class of the server high or critical.
func verbOf(rv *review) (string, bool) {
	verb := rv.verb
	if verb == "" {
		verb = "Apply"
	}
	danger := dangerVerbs[verb] || rv.effects.GetRiskClass() >= apiv1.RiskClass_RISK_CLASS_HIGH
	if rv.own && (rv.effects.GetSecondOwner() || rv.effects.GetRequirement().GetApprovers() > 0) {
		verb = "Propose"
	}
	return verb, danger
}

// typedName is the name that the user types to confirm an own critical change (question 581, checklist rule 6 of
// plan 53): the name of its object, else the name of the network. Empty when governance confirms the change: a second
// approver (four-eyes), or a step-up on this review (the password, a passkey, the step-up for the change set).
func (s *Server) typedName(rv *review, who *apiv1.WhoAmIResponse) string {
	e := rv.effects
	if !rv.own || e.GetRiskClass() < apiv1.RiskClass_RISK_CLASS_CRITICAL || e.GetSecondOwner() ||
		e.GetRequirement().GetApprovers() > 0 || rv.eachChange || rv.passkeyApprove || rv.stepUpFor != nil {
		return ""
	}
	if !rv.noStepUp && needsStepUp(e, who, s.o.Now(), rv.reject, rv.author) {
		return ""
	}
	if rv.object != "" {
		return rv.object
	}
	return who.GetNetworkName()
}
