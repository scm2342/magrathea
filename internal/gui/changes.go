package gui

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (s *Server) changeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /changes", s.changesPage)
	mux.HandleFunc("POST /changes/{id}/rebase", s.rebasePost)
	mux.HandleFunc("POST /rollout/continue", s.rolloutContinue)
	mux.HandleFunc("POST /revisions/{n}/rollback", s.rollbackPost)
	mux.HandleFunc("POST /changes/{id}/{action}", s.decidePost)
	mux.HandleFunc("GET /policy", s.policyPage)
	mux.HandleFunc("GET /policy/edit", s.policyEditPage)
	mux.HandleFunc("POST /policy/edit", s.policyEditPost)
}

// ---- Changes (plans/19, plans/20): the proposals, their review, approve and reject.

type changesView struct {
	Rows      []changeRow
	Conflicts []changeRow // the own change sets in conflict: they need a rebase
	Revisions []revisionRow
	ChainOK   bool
	Rollout   *apiv1.GetRolloutResponse // the staged rollout (plans/08 G7); nil or start 0: none
	RolloutAt string
	Count     uint32 // the number of revisions (change list -n; 1 to 1000, default 20)
	Open      string // the change set whose review is open (the link of the dashboard)
}

type revisionRow struct {
	Number                  uint64
	Author, Applied, Change string
	Ops, Undo               []op
	Reversible              bool
}

type changeRow struct {
	ID, Risk, Author, Origin, Expires string
	Document                          string // the network document of the change set (plan 43 §9)
	Operations                        int
	Waits                             bool
	Lines, Warnings                   []string // the review
	Ops                               []op     // the operations
	Approvals                         []string
}

func (s *Server) changesPage(w http.ResponseWriter, r *http.Request) {
	d, l, ok := s.adminPage(w, r, "changes", "Changes")
	if !ok {
		return
	}
	login := loginOf(l.users)
	names := s.names(r) // release 0.28: "name (ID)" in the operations
	proposers := s.proposersOf(r, l.changes)
	v := &changesView{Count: 20, Open: r.URL.Query().Get("open")}
	if n, err := strconv.ParseUint(r.URL.Query().Get("revisions"), 10, 32); err == nil && n > 0 && n <= maxRevisions {
		v.Count = uint32(n)
	}
	now := s.o.Now()
	for _, c := range l.changes {
		row := changeRow{ID: c.CS.GetId(), Risk: admin.RiskName(c.GetEffects()),
			Author: admin.AuthorText(c.CS, login, proposers), Document: admin.DocumentText(c.CS),
			Origin: c.CS.GetOrigin(), Operations: len(c.CS.GetOperations()), Waits: c.WaitsFor(d.Who.GetUserId()),
			Expires: short(time.UnixMilli(c.CS.GetExpiresMs()).Sub(now))}
		row.Lines, row.Warnings = reviewLines(c.GetEffects())
		for _, o := range c.CS.GetOperations() {
			row.Ops = append(row.Ops, opView(o, names))
		}
		for _, ap := range c.Approvals {
			row.Approvals = append(row.Approvals, fmt.Sprintf("%s %s at %s", admin.ApproverText(ap, login, proposers),
				strings.ToLower(strings.TrimPrefix(ap.GetDecision().String(), "DECISION_")),
				time.UnixMilli(ap.GetTimeMs()).Local().Format(time.DateTime)))
		}
		v.Rows = append(v.Rows, row)
	}
	var conflicts []*apiv1.GetChangeSetResponse
	var revs []*apiv1.Revision
	err := s.do(r, func(ctx context.Context) (err error) {
		if conflicts, err = s.b.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_CONFLICT); err != nil {
			return err
		}
		if revs, err = s.b.Revisions(ctx, v.Count); err != nil {
			return err
		}
		v.Rollout, err = s.b.Rollout(ctx)
		return err
	})
	if v.Rollout.GetStartIndex() > 0 {
		v.RolloutAt = time.UnixMilli(v.Rollout.GetStartedMs()).Local().Format(time.DateTime)
	}
	if err != nil {
		d.Error = addErr(d.Error, "", err)
	}
	for _, g := range conflicts {
		c := admin.Decode(g)
		if c.CS.GetAuthorUserId() != d.Who.GetUserId() {
			continue // only the author can rebase
		}
		row := changeRow{ID: c.CS.GetId(), Risk: admin.RiskName(c.GetEffects()), Author: login(c.CS.GetAuthorUserId()),
			Origin: c.CS.GetOrigin(), Operations: len(c.CS.GetOperations())}
		for _, o := range c.CS.GetOperations() {
			row.Ops = append(row.Ops, opView(o, names))
		}
		v.Conflicts = append(v.Conflicts, row)
	}
	v.ChainOK = admin.ChainOK(revs)
	for _, rv := range revs {
		row := revisionRow{Number: rv.GetNumber(), Author: rv.GetAuthorLogin(), Change: rv.GetChangeSetId(),
			Applied: time.UnixMilli(rv.GetAppliedMs()).Local().Format(time.DateTime), Reversible: rv.GetReversible() && rv.GetNumber() > 0}
		for _, o := range rv.GetOperations() {
			row.Ops = append(row.Ops, opView(o, names))
		}
		for _, o := range rv.GetUndo() {
			row.Undo = append(row.Undo, opView(o, names))
		}
		v.Revisions = append(v.Revisions, row)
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
		fail(w, r, "/device", "Your roles can not read the network.")
		return nil, nil, false
	}
	l, err := s.fetch(r, page)
	if err != nil {
		d.Error = addErr(d.Error, "", err)
	}
	d.Badge = badge(l, d.Who.GetUserId())
	return d, l, true
}

// proposersOf are the proposers of the network when a change set of the list has one as its author (else nil: no
// call). An error gives nil: the review shows the ID of the proposer.
func (s *Server) proposersOf(r *http.Request, changes []*admin.Decoded) []*apiv1.Proposer {
	if !slices.ContainsFunc(changes, func(c *admin.Decoded) bool { return c.CS.GetProposerId() != "" }) {
		return nil
	}
	var ps []*apiv1.Proposer
	_ = s.do(r, func(ctx context.Context) (err error) { ps, err = s.b.Proposers(ctx); return err })
	return ps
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
		fail(w, r, back, errText(err))
		return
	}
	var d *admin.Decoded
	for _, g := range cs {
		if c := admin.Decode(g); c.CS.GetId() == r.PathValue("id") {
			d = c
		}
	}
	if d == nil {
		fail(w, r, back, "No proposal "+r.PathValue("id")+" (decided or expired).")
		return
	}
	id := d.CS.GetId()
	if !d.WaitsFor(who.GetUserId()) {
		fail(w, r, back, "You decided on "+id+" already.")
		return
	}
	author := admin.AuthorText(d.CS, loginOf(users), s.proposersOf(r, []*admin.Decoded{d}))
	title := "Approve change set " + id + " by " + author
	if !approve {
		title = "Reject change set " + id + " by " + author
	}
	names := s.names(r)
	var ops []op
	for _, o := range d.CS.GetOperations() {
		ops = append(ops, opView(o, names))
	}
	b := s.b
	own := d.CS.GetAuthorUserId() == who.GetUserId()
	// S-171: the requirement of the node for the author or for an approver (an older node: the settings).
	rv := &review{title: title, verb: map[bool]string{true: "Approve", false: "Reject"}[approve], back: back,
		effects: d.GetEffects(), noStepUp: !approve && own,
		reject: !approve, stepUpFor: changeSetFor(d, approve, admin.NeedsStepUpForChange(d.GetEffects(), own,
			who.GetStepUpEachChange())), changeID: id,
		passkeyApprove: approve && admin.NeedsPasskey(d.GetEffects(), own, who.GetStepUpCritical()),
		ops:            ops, author: own,
	}
	if o := d.CS.GetOrigin(); o != "" {
		rv.note = "From \"" + o + "\" (set by the client, not verified)."
	}
	if t := admin.DocumentText(d.CS); t != "" {
		rv.note = strings.TrimSpace(rv.note + " A " + t + ".")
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
			resp, err = b.DecideReviewed(ctx, id, d.BodyHash(), approve)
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
				if t := op.GetCreateWorkloadToken(); t != nil { // release 0.58 (plan 73 §12)
					if text, ok := b.JoinTexts(ctx, d)[t.GetId()]; ok {
						// S-631: the result of a class token, not of a device.
						res.joinText, res.mode = text, "workload"
						res.joinNote = workloadTokenTitle(workloadClassName(ctx, b, t.GetClassId()), t) + ". " +
							workloadJoinNote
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
		if g := admin.GuardOf(d.GetEffects()); g != "" { // plan 43 §7, plan 50 §5
			return result{notice: title + ": recorded, but it does not apply: " + g + "."}, nil
		}
		return result{notice: title + ": recorded; it waits for more approvals."}, nil
	}
	if rv.passkeyApprove {
		rv.passkeyBegin = func(ctx context.Context) ([]byte, error) {
			p, err := b.PrepareDecision(ctx, id, d.BodyHash(), true)
			if err != nil {
				return nil, err
			}
			s.mu.Lock()
			rv.pending, rv.assertion = p, nil
			s.mu.Unlock()
			return p.Challenge(), nil
		}
	}
	rid := s.addReview(r, rv)
	http.Redirect(w, r, "/review/"+rid, http.StatusSeeOther)
}

// ---- Policy (plans/17): the text, and the edit in the browser instead of $EDITOR (plans/29).

type policyView struct {
	Revision uint64
	Text     string
	CanEdit  bool
	Edit     bool
	Now      bool // without the canary phase (admin policy set -now; plan 55 §6)
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request, edit bool) {
	d, _, ok := s.adminPage(w, r, "policy", "Policy")
	if !ok {
		return
	}
	var p *apiv1.GetPolicyResponse
	if err := s.do(r, func(ctx context.Context) (err error) { p, err = s.b.Policy(ctx); return err }); err != nil {
		d.Error = addErr(d.Error, "policy", err)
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
	now := r.PostFormValue("now") != ""                               // without the canary phase (policy set -now)
	ops := []*raftv1.Operation{admin.Op(&raftv1.SetPolicy{Text: text})}
	if now {
		ops = append(ops, admin.Op(&raftv1.RolloutNow{}))
	}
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
			effects, p, prepErr = s.b.Prepare(ctx, ops...)
		}
		return nil
	})
	if err != nil {
		fail(w, r, "/policy", "Policy: "+errText(err))
		return
	}
	if text == cur.GetText() {
		inform(w, r, "/policy", "The policy did not change.")
		return
	}
	if prepErr != nil {
		d, _, ok := s.adminPage(w, r, "policy", "Policy")
		if !ok {
			return
		}
		d.Error = addErr(d.Error, "The node does not accept the policy", prepErr)
		d.Page = &policyView{Revision: cur.GetRevision(), Text: text, Edit: true, Now: now}
		s.pages.renderStatus(w, r, "policy", d, http.StatusUnprocessableEntity)
		return
	}
	id := s.addReview(r, s.changeReview(&review{title: "Set the policy", verb: "Apply", back: "/policy", effects: effects}, "Set the policy",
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

// rebasePost proposes an own change set in conflict again at the current revision (as magrathea change rebase);
// the new proposal waits for its approvals in the list.
func (s *Server) rebasePost(w http.ResponseWriter, r *http.Request) {
	const back = "/changes"
	var id string
	err := s.do(r, func(ctx context.Context) (err error) { id, _, err = s.b.Rebase(ctx, r.PathValue("id")); return err })
	if err != nil {
		fail(w, r, back, "Rebase: "+errText(err))
		return
	}
	redirect(w, r, back, "Proposed again as "+id+" at the current revision: review and approve it in the list.")
}

// rollbackPost reverts a revision with a new change set of its undo operations (as magrathea change rollback): the
// review first.
func (s *Server) rollbackPost(w http.ResponseWriter, r *http.Request) {
	const back = "/changes"
	n, err := strconv.ParseUint(r.PathValue("n"), 10, 64)
	if err != nil || n == 0 {
		fail(w, r, back, "No revision "+r.PathValue("n")+".")
		return
	}
	var revs []*apiv1.Revision
	if err := s.do(r, func(ctx context.Context) (err error) { revs, err = s.b.Revisions(ctx, maxRevisions); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	for _, rv := range revs {
		if rv.GetNumber() != n {
			continue
		}
		if !rv.GetReversible() || len(rv.GetUndo()) == 0 {
			fail(w, r, back, fmt.Sprintf("Revision %d can not be rolled back (an operation has no inverse: a deletion, "+
				"a revocation, an approval, a new user or profile).", n))
			return
		}
		s.change(w, r, back, "Roll back", fmt.Sprintf("Roll back revision %d (by %s)", n, rv.GetAuthorLogin()),
			"A new revision with the undo operations; the history stays.", rv.GetUndo()...)
		return
	}
	fail(w, r, back, fmt.Sprintf("Revision %d is not one of the newest %d; use magrathea change rollback %d.", n,
		maxRevisions, n))
}

// maxRevisions is the largest count of revisions on the page Changes. The rollback reads as many, so that each
// "Roll back …" that the page shows works (plan 67 B13, GUI-08).
const maxRevisions = 1000

// rolloutContinue sends a halted staged rollout to all hosts (as magrathea admin rollout continue).
func (s *Server) rolloutContinue(w http.ResponseWriter, r *http.Request) {
	const back = "/changes"
	var ro *apiv1.GetRolloutResponse
	if err := s.do(r, func(ctx context.Context) (err error) { ro, err = s.b.Rollout(ctx); return err }); err != nil {
		fail(w, r, back, errText(err))
		return
	}
	if ro.GetState() != "halted" {
		fail(w, r, back, "No halted rollout; nothing changed.")
		return
	}
	s.change(w, r, back, "Continue anyway", fmt.Sprintf("Continue the rollout of revision %d to all hosts", ro.GetRevision()),
		"The canaries stopped it: "+ro.GetReason(), admin.Op(&raftv1.ContinueRollout{StartIndex: ro.GetStartIndex()}))
}

// names are the names of the IDs of the network for the operations (admin.OpText); a list that the session can not
// read is left out.
func (s *Server) names(r *http.Request) admin.Names {
	n := admin.Names{}
	_ = s.do(r, func(ctx context.Context) error {
		if us, err := s.b.Users(ctx); err == nil {
			for _, u := range us {
				n[u.GetId()] = u.GetLogin()
			}
		}
		if gs, err := s.b.Groups(ctx); err == nil {
			for _, g := range gs {
				n[g.GetId()] = g.GetName()
			}
		}
		if hs, err := s.b.Hosts(ctx); err == nil {
			for _, h := range hs {
				n[h.GetId()] = h.GetName()
			}
		}
		if ps, err := s.b.Profiles(ctx); err == nil {
			for _, p := range ps {
				n[p.GetId()] = p.GetName()
			}
		}
		if rs, err := s.b.Routes(ctx); err == nil {
			for _, rt := range rs {
				n[rt.GetId()] = rt.GetName()
			}
		}
		if l, err := s.b.K8sClusters(ctx); err == nil { // S-632
			n.AddK8sClusters(l)
		}
		if l, err := s.b.WorkloadClasses(ctx); err == nil {
			n.AddWorkloads(l)
		}
		if l, err := s.b.Gatekeepers(ctx); err == nil { // plan 79
			n.AddGatekeepers(l)
		}
		return nil
	})
	return n
}
