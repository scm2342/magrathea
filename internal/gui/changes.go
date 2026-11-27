package gui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/encoding/protojson"
)

func (s *Server) changeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /changes", s.changesPage)
	mux.HandleFunc("POST /changes/{id}/{action}", s.decidePost)
	mux.HandleFunc("GET /policy", s.policyPage)
	mux.HandleFunc("GET /policy/edit", s.policyEditPage)
	mux.HandleFunc("POST /policy/edit", s.policyEditPost)
}

// ---- Changes (plans/19, plans/20): the proposals, their review, approve and reject.

type changesView struct {
	Rows []changeRow
}

type changeRow struct {
	ID, Risk, Author, Origin, Expires string
	Operations                        int
	Waits                             bool
	Lines                             []string // the review
	Ops                               []string // the operations (JSON)
	Approvals                         []string
}

func (s *Server) changesPage(w http.ResponseWriter, r *http.Request) {
	d, l, ok := s.adminPage(w, r, "changes", "Changes")
	if !ok {
		return
	}
	login := loginOf(l.users)
	v := &changesView{}
	now := s.o.Now()
	for _, c := range l.changes {
		row := changeRow{ID: c.CS.GetId(), Risk: admin.RiskName(c.GetEffects()), Author: login(c.CS.GetAuthorUserId()),
			Origin: c.CS.GetOrigin(), Operations: len(c.CS.GetOperations()), Waits: c.WaitsFor(d.Who.GetUserId()),
			Expires: short(time.UnixMilli(c.CS.GetExpiresMs()).Sub(now))}
		for i, line := range admin.ReviewLines(c.GetEffects()) {
			if i > 0 {
				row.Lines = append(row.Lines, strings.TrimSpace(line))
			}
		}
		for _, op := range c.CS.GetOperations() {
			b, _ := protojson.Marshal(op)
			row.Ops = append(row.Ops, string(b))
		}
		for _, ap := range c.Approvals {
			row.Approvals = append(row.Approvals, fmt.Sprintf("%s %s at %s", login(ap.GetUserId()),
				strings.ToLower(strings.TrimPrefix(ap.GetDecision().String(), "DECISION_")),
				time.UnixMilli(ap.GetTimeMs()).Local().Format(time.DateTime)))
		}
		v.Rows = append(v.Rows, row)
	}
	d.Page = v
	s.pages.renderStatus(w, r, "changes", d, http.StatusOK)
}

// adminPage checks the session and the role, and fetches the data of the page with the badge.
func (s *Server) adminPage(w http.ResponseWriter, r *http.Request, page, title string) (*pageData, *lists, bool) {
	d := s.base(r, page, title)
	if !d.LoggedIn {
		http.Redirect(w, r, "/login?next=/"+page, http.StatusSeeOther)
		return nil, nil, false
	}
	if !canRead(d.Who.GetRoles()) {
		redirect(w, r, "/device", "Your roles can not read the network.")
		return nil, nil, false
	}
	l, err := s.fetch(r, page)
	if err != nil {
		d.Error = joinErr(d.Error, err.Error())
	}
	d.Badge = badge(l, d.Who.GetUserId())
	return d, l, true
}

func loginOf(users []*apiv1.User) func(string) string {
	return func(id string) string {
		for _, u := range users {
			if u.GetId() == id {
				return u.GetLogin()
			}
		}
		return id
	}
}

// decidePost shows the review of a proposal, then signs the decision (plans/19). A rejection ends the proposal; the
// rejection of a proposal of another user needs a step-up for the risk medium and higher (F17), without a passkey.
func (s *Server) decidePost(w http.ResponseWriter, r *http.Request) {
	const back = "/changes"
	approve := r.PathValue("action") == "approve"
	if !approve && r.PathValue("action") != "reject" {
		http.NotFound(w, r)
		return
	}
	var cs []*apiv1.GetChangeSetResponse
	var who *apiv1.WhoAmIResponse
	var users []*apiv1.User
	err := s.do(r, func(ctx context.Context) (err error) {
		if who, err = s.b.WhoAmI(ctx); err != nil {
			return err
		}
		if users, err = s.b.Users(ctx); err != nil {
			return err
		}
		cs, err = s.b.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
		return err
	})
	if err != nil {
		redirect(w, r, back, err.Error())
		return
	}
	var d *admin.Decoded
	for _, g := range cs {
		if c := admin.Decode(g); c.CS.GetId() == r.PathValue("id") {
			d = c
		}
	}
	if d == nil {
		redirect(w, r, back, "No proposal "+r.PathValue("id")+" (decided or expired).")
		return
	}
	id := d.CS.GetId()
	if !d.WaitsFor(who.GetUserId()) {
		redirect(w, r, back, "You decided on "+id+" already.")
		return
	}
	title := "Approve change set " + id
	if !approve {
		title = "Reject change set " + id
	}
	b := s.b
	rv := &review{title: title, back: back, effects: d.GetEffects(), noStepUp: !approve && d.CS.GetAuthorUserId() == who.GetUserId(),
		reject: !approve, stepUpFor: changeSetFor(d, approve, who.GetStepUpEachChange()), changeID: id,
		passkeyApprove: approve && passkeyApproval(who.GetStepUpCritical(), d.GetEffects().GetRiskClass()),
		note: fmt.Sprintf("By %s; %s (the page Changes shows them).", loginOf(users)(d.CS.GetAuthorUserId()),
			plural(len(d.CS.GetOperations()), "operation", "operations")),
	}
	rv.run = func(ctx context.Context) (result, error) {
		s.mu.Lock()
		pending, assertion := rv.pending, rv.assertion
		s.mu.Unlock()
		var resp *apiv1.ApproveChangeSetResponse
		var err error
		if pending != nil && assertion != nil {
			resp, err = pending.Submit(ctx, assertion) // the approval of the passkey ceremony (F21)
		} else {
			resp, err = b.Decide(ctx, id, approve)
		}
		if err != nil {
			return result{}, err
		}
		switch resp.GetState() {
		case apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED:
			res := result{notice: fmt.Sprintf("%s: applied, revision %d.", title, resp.GetRevision())}
			// A join token of an MCP proposal: its value is on this device; show the join text (plans/22).
			for _, op := range d.CS.GetOperations() {
				if t := op.GetCreateToken(); t != nil {
					if text, ok := b.JoinTexts(ctx, d)[t.GetId()]; ok {
						res.joinText, res.mode = text, t.GetApprovalMode()
						break
					}
				}
			}
			return res, nil
		case apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED:
			return result{notice: title + ": rejected."}, nil
		case apiv1.ChangeSetState_CHANGE_SET_STATE_SIGNING:
			return result{notice: title + ": approved; the cluster manifest waits for the signatures of the voter nodes."}, nil
		}
		return result{notice: title + ": recorded; it waits for more approvals."}, nil
	}
	if rv.passkeyApprove {
		rv.passkeyBegin = func(ctx context.Context) ([]byte, error) {
			p, err := b.PrepareDecision(ctx, id, true)
			if err != nil {
				return nil, err
			}
			s.mu.Lock()
			rv.pending, rv.assertion = p, nil
			s.mu.Unlock()
			return p.Challenge(), nil
		}
	}
	rid := s.addReview(rv)
	http.Redirect(w, r, "/review/"+rid, http.StatusSeeOther)
}

// passkeyApproval reports whether the policy of the network needs a passkey in an approval of this risk class
// (F21, question 150; the state machine checks it).
func passkeyApproval(policy string, risk apiv1.RiskClass) bool {
	return (policy == "webauthn" && risk >= apiv1.RiskClass_RISK_CLASS_CRITICAL) ||
		(policy == "webauthn-high" && risk >= apiv1.RiskClass_RISK_CLASS_HIGH)
}

// ---- Policy (plans/17): the text, and the edit in the browser instead of $EDITOR (plans/29).

type policyView struct {
	Revision uint64
	Text     string
	CanEdit  bool
	Edit     bool
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request, edit bool) {
	d, _, ok := s.adminPage(w, r, "policy", "Policy")
	if !ok {
		return
	}
	var p *apiv1.GetPolicyResponse
	if err := s.do(r, func(ctx context.Context) (err error) { p, err = s.b.Policy(ctx); return err }); err != nil {
		d.Error = joinErr(d.Error, "policy: "+err.Error())
	}
	d.Page = &policyView{Revision: p.GetRevision(), Text: p.GetText(), Edit: edit}
	s.pages.renderStatus(w, r, "policy", d, http.StatusOK)
}

func (s *Server) policyPage(w http.ResponseWriter, r *http.Request)     { s.policy(w, r, false) }
func (s *Server) policyEditPage(w http.ResponseWriter, r *http.Request) { s.policy(w, r, true) }

// policyEditPost asks the node for the review of the new text. A syntax error or a rejection shows the edit page
// again, with the text of the user and the error.
func (s *Server) policyEditPost(w http.ResponseWriter, r *http.Request) {
	text := strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n") // browsers send CRLF in a text area
	var cur *apiv1.GetPolicyResponse
	var effects *apiv1.Effects
	var p Pending
	var prepErr error
	var who *apiv1.WhoAmIResponse
	err := s.do(r, func(ctx context.Context) (err error) {
		if who, err = s.b.WhoAmI(ctx); err != nil {
			return err
		}
		if cur, err = s.b.Policy(ctx); err != nil {
			return err
		}
		if text != cur.GetText() {
			effects, p, prepErr = s.b.Prepare(ctx, admin.Op(&raftv1.SetPolicy{Text: text}))
		}
		return nil
	})
	if err != nil {
		redirect(w, r, "/policy", "Policy: "+err.Error())
		return
	}
	if text == cur.GetText() {
		redirect(w, r, "/policy", "The policy did not change.")
		return
	}
	if prepErr != nil {
		d, _, ok := s.adminPage(w, r, "policy", "Policy")
		if !ok {
			return
		}
		d.Error = joinErr(d.Error, "The node does not accept the policy: "+prepErr.Error())
		d.Page = &policyView{Revision: cur.GetRevision(), Text: text, Edit: true}
		s.pages.renderStatus(w, r, "policy", d, http.StatusUnprocessableEntity)
		return
	}
	id := s.addReview(s.changeReview(&review{title: "Set the policy", back: "/policy", effects: effects}, "Set the policy",
		p, who))
	http.Redirect(w, r, "/review/"+id, http.StatusSeeOther)
}

// changeSetFor is the hash of a proposal with an origin (MCP) for the step-up of its approval (F31), else nil.
func changeSetFor(d *admin.Decoded, approve, eachChange bool) []byte {
	if !approve || (d.CS.GetOrigin() == "" && !eachChange) { // eachChange: auth.step_up.each_change (question 141)
		return nil
	}
	h := sha256.Sum256(d.GetChangeSet().GetBody())
	return h[:]
}
