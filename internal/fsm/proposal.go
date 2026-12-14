package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// applyProposeChangeSet records a change set with the approvals of its author (plans/19). If they are sufficient
// for its risk class, the change set is applied at once (as ApplyChangeSet version 2); else it waits as proposed
// for more approvals (ApproveChangeSet). The step-up of each approval is checked with the time of this command.
func applyProposeChangeSet(ctx context.Context, a *apply) error {
	return proposeChangeSet(ctx, a, false)
}

// applyProposeChangeSetV2 is version 2 (plans/22, question 91): it also records a change set without approvals (an
// MCP proposal), and checks the form of ChangeSet.origin. Such a change set applies only with the approval of its
// author (settle).
func applyProposeChangeSetV2(ctx context.Context, a *apply) error {
	return proposeChangeSet(ctx, a, true)
}

// applyProposeChangeSetV3 is version 3 (release 0.40, plan 43 §8.2): version 2 with a network document (the check of
// §8.3) and replace.
func applyProposeChangeSetV3(ctx context.Context, a *apply) error {
	return proposeChangeSet(ctx, a, true)
}

// maxOrigin is the length limit of ChangeSet.origin.
const maxOrigin = 120

func proposeChangeSet(ctx context.Context, a *apply, v2 bool) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	p := &raftv1.ProposeChangeSet{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ProposeChangeSet")
	}
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("time_ms not set")
	}
	if err := a.fresh(now); err != nil {
		return err
	}
	in, err := verifyChangeSet(ctx, a, net, p.GetChangeSet(), now, a.env.GetSigner())
	if err != nil {
		return err
	}
	if err := attachDocument(ctx, a, in, p, a.env.GetVersion()); err != nil {
		return err
	}
	if in.proposer { // plan 43 §6.2, §6.5
		if err := checkProposerProposal(ctx, a, in, p); err != nil {
			return err
		}
	}
	fixes, err := gateOpen(ctx, a, featureFixes043)
	if err != nil {
		return err
	}
	if fixes && in.cs.GetExpiresMs()-in.cs.GetCreatedMs() > maxChangeSetLife { // S-280
		return reject("the change set expires more than %d days after its creation", maxChangeSetLife/86400_000)
	}
	if fixes044, err := gateOpen(ctx, a, featureFixes044); err != nil {
		return err
	} else if fixes044 && (in.cs.GetCreatedMs() < 0 || in.cs.GetExpiresMs() < in.cs.GetCreatedMs()) {
		// S-299: the difference above overflows for a creation time near the minimum of int64.
		return reject("the change set has a negative creation time, or expires before its creation")
	}
	if p.GetReplace() && in.doc != nil {
		if err := withdrawOlder(ctx, a, in); err != nil {
			return err
		}
	}
	if v2 {
		o := in.cs.GetOrigin()
		if len(o) > maxOrigin || !utf8.ValidString(o) || strings.IndexFunc(o, unicode.IsControl) >= 0 {
			return reject("origin: at most %d characters, without control characters", maxOrigin)
		}
	}
	var approvals []approval
	if !v2 || len(p.GetApprovals()) > 0 {
		if approvals, err = verifyApprovals(ctx, a, in, p.GetApprovals()); err != nil {
			return err
		}
	}
	res, rv, err := settle(ctx, a, in, nil, approvals, now, a.env.GetPayload(), false, func(rv *Review) error {
		return insertChangeSet(ctx, a, in, "applied", rv.Effects.Hash(), approvals)
	})
	switch {
	case err != nil || res == settleApplied:
		return err
	case res == settleSigning:
		return insertChangeSet(ctx, a, in, "approved", rv.Effects.Hash(), approvals)
	}
	if fixes && !in.proposer { // S-280: the proposer has its own limit (plan 43 §6.5)
		fixes045, err := gateOpen(ctx, a, featureFixes045)
		if err != nil {
			return err
		}
		if fixes045 { // S-302: the expired proposals go, and the limit counts each open proposal of the user
			if err := pruneUserProposals(ctx, a, in, now); err != nil {
				return err
			}
		}
		fixes046, err := gateOpen(ctx, a, featureFixes046)
		if err != nil {
			return err
		}
		if fixes046 { // S-316: the withdrawn proposals go too
			if err := pruneWithdrawnProposals(ctx, a, in); err != nil {
				return err
			}
		}
		if err := checkUserProposals(ctx, a, in, fixes045); err != nil {
			return err
		}
	}
	return insertChangeSet(ctx, a, in, "proposed", rv.Effects.Hash(), approvals)
}

const (
	// maxUserProposals is the number of open proposals of a user on the current revision (S-280): a user without a
	// limit fills the state of all nodes and hides the real proposals in the lists.
	maxUserProposals = 10
	// maxChangeSetLife is the longest time from the creation of a proposal to its expiry (S-280; the clients use 7
	// days, admin.ProposalLifetime).
	maxChangeSetLife = int64(30 * 86400_000)
)

// checkUserProposals refuses a new proposal of a user that has maxUserProposals open proposals on this revision (all:
// on each revision; S-302, after pruneUserProposals).
func checkUserProposals(ctx context.Context, a *apply, in *csInput, all bool) error {
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM change_sets WHERE author_user_id = ? AND state = 'proposed'
		AND (base_revision = ? OR ?) AND (proposer_id IS NULL OR proposer_id = '')`, in.author, in.current, all).Scan(&n); err != nil {
		return err
	}
	if n >= maxUserProposals {
		return reject("%d open proposals of the user on this revision: approve, reject or withdraw one first", n)
	}
	return nil
}

// pruneUserProposals deletes the expired proposals of the author (S-302): nobody can approve or rebase them; only
// their approvals refer to them. A proposal in conflict (an older revision) stays: the author can rebase it, and it
// counts in checkUserProposals until the author withdraws it or it expires (at most maxChangeSetLife). Without this, a
// user who makes a new revision alone (a change of the own device) left maxUserProposals rows on each revision.
func pruneUserProposals(ctx context.Context, a *apply, in *csInput, now int64) error {
	const dead = `SELECT id FROM change_sets WHERE network_id = ?1 AND author_user_id = ?2 AND state = 'proposed'
		AND (proposer_id IS NULL OR proposer_id = '') AND expires_ms <= ?3`
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM change_set_approvals WHERE change_set_id IN (`+dead+`)`,
		in.net.id, in.author, now); err != nil {
		return err
	}
	_, err := a.tx.ExecContext(ctx, `DELETE FROM change_sets WHERE id IN (`+dead+`)`, in.net.id, in.author, now)
	return err
}

// pruneWithdrawnProposals keeps the newest maxUserProposals proposals of the author that the author rejected and that
// no other user decided (withdrawn), and deletes the older ones (S-316, SR-2026-12-14): nobody can approve them, and
// only the rejection of the author refers to them. Without this, a user who proposes and withdraws in a loop grows the
// state of all nodes without a bound. The newest ones stay readable for the author. A proposal that another user
// rejected stays (a decision of that user).
func pruneWithdrawnProposals(ctx context.Context, a *apply, in *csInput) error {
	const old = `SELECT id FROM change_sets cs WHERE network_id = ?1 AND author_user_id = ?2 AND state = 'rejected'
		AND (proposer_id IS NULL OR proposer_id = '')
		AND NOT EXISTS (SELECT 1 FROM change_set_approvals ap WHERE ap.change_set_id = cs.id AND ap.user_id <> ?2)
		ORDER BY created_ms DESC, id DESC LIMIT -1 OFFSET ?3`
	if _, err := a.tx.ExecContext(ctx, `DELETE FROM change_set_approvals WHERE change_set_id IN (`+old+`)`,
		in.net.id, in.author, maxUserProposals); err != nil {
		return err
	}
	_, err := a.tx.ExecContext(ctx, `DELETE FROM change_sets WHERE id IN (`+old+`)`, in.net.id, in.author,
		maxUserProposals)
	return err
}

// applyApproveChangeSet adds an approval or a rejection to a proposed change set (plans/19). A rejection ends the
// proposal. When the approvals are sufficient, the change set is applied: the revision hash covers the change set
// and all approvals (an ApplyChangeSet message). A proposal on an older base revision is a conflict, and an expired
// one can not be approved: the author makes a new change set.
func applyApproveChangeSet(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	p := &raftv1.ApproveChangeSet{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ApproveChangeSet")
	}
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("time_ms not set")
	}
	if err := a.fresh(now); err != nil {
		return err
	}
	body := &raftv1.Approval{}
	if err := proto.Unmarshal(p.GetApproval().GetBody(), body); err != nil {
		return reject("malformed approval")
	}
	if a.env.GetSigner() != body.GetUserId() && body.GetProposerId() == "" {
		return reject("envelope signer %q is not the approver", a.env.GetSigner())
	}
	var id, state string
	var signedRaw []byte
	err = a.tx.QueryRowContext(ctx, `SELECT id, state, signed FROM change_sets WHERE hash = ? AND network_id = ?`,
		body.GetChangeSetHash(), net.id).Scan(&id, &state, &signedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("no change set with this hash")
	}
	if err != nil {
		return err
	}
	if state != "proposed" {
		return reject("change set %s is %s, not proposed", id, state)
	}
	signedCS := &signv1.Signed{}
	if err := proto.Unmarshal(signedRaw, signedCS); err != nil {
		return err
	}
	if body.GetProposerId() != "" { // plan 43 §4.2: Withdraw of a proposer
		return withdrawByProposer(ctx, a, net, body, p.GetApproval(), id, state, signedCS, now)
	}
	// The change set again with the rules of version 1 at this time: expiry and base revision (conflict). With the
	// gate check/reject-proposal, a rejection of a proposal in conflict is permitted (else it stays until it expires),
	// and the author can withdraw the own proposal.
	rejecting := body.GetDecision() == raftv1.Approval_DECISION_REJECT
	withdrawal := false
	if rejecting {
		if withdrawal, err = gateOpen(ctx, a, featureRejectProposal); err != nil {
			return err
		}
	}
	checkBase := !withdrawal
	author := cs(signedCS).GetAuthorUserId()
	if author == "" {
		author = cs(signedCS).GetProposerId()
	}
	in, err := verifyChangeSetBase(ctx, a, net, signedCS, now, author, checkBase)
	if err != nil {
		return err
	}
	if !rejecting { // plan 43 §8.3: the approval checks the document of the change set again
		if err := loadDocument(ctx, a, in, id); err != nil {
			return err
		}
	}
	ap, err := verifyApproval(ctx, a, in, 0, p.GetApproval())
	if err != nil {
		return err
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM change_set_approvals WHERE change_set_id = ? AND user_id = ?`,
		id, ap.user).Scan(&n); err != nil {
		return err
	}
	breakGlass := p.GetRootApproval() != nil
	if breakGlass {
		if err := verifyRootApproval(ctx, a, in, ap, p.GetRootApproval()); err != nil {
			return err
		}
	}
	// An owner who approved already (for example, the author) can approve again with the root (break-glass); the author
	// can withdraw the own proposal (the gate check/reject-proposal).
	withdrawal = withdrawal && n > 0 && ap.user == in.author
	if n > 0 && !breakGlass && !withdrawal {
		return reject("user %s already decided on change set %s", ap.user, id)
	}
	if err := checkDecider(ctx, a, in, ap, now); err != nil {
		return err
	}
	if ap.body.GetDecision() == raftv1.Approval_DECISION_REJECT {
		if withdrawal { // the rejection of the author replaces the own approval
			if _, err := a.tx.ExecContext(ctx, `DELETE FROM change_set_approvals WHERE change_set_id = ? AND user_id = ?`,
				id, ap.user); err != nil {
				return err
			}
		}
		if err := insertApproval(ctx, a, id, ap); err != nil {
			return err
		}
		_, err := a.tx.ExecContext(ctx, `UPDATE change_sets SET state = 'rejected' WHERE id = ?`, id)
		return err
	}
	recorded, err := recordedApprovals(ctx, a, in, id)
	if err != nil {
		return err
	}
	if n > 0 { // break-glass of an owner who approved already: the new approval replaces the recorded one
		var keep []approval
		var keepSigned []*signv1.Signed
		for i, r := range recorded.approvals {
			if r.user != ap.user {
				keep, keepSigned = append(keep, r), append(keepSigned, recorded.signed[i])
			}
		}
		recorded.approvals, recorded.signed = keep, keepSigned
	}
	all := append(append([]*signv1.Signed{}, recorded.signed...), p.GetApproval())
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(&raftv1.ApplyChangeSet{ChangeSet: signedCS,
		Approvals: all, TimeMs: now, RootApproval: p.GetRootApproval()})
	if err != nil {
		return err
	}
	record := func() error {
		if n > 0 {
			_, err := a.tx.ExecContext(ctx, `UPDATE change_set_approvals SET signed = ?, time_ms = ? WHERE change_set_id = ? AND user_id = ?`,
				ap.signed, ap.body.GetTimeMs(), id, ap.user)
			return err
		}
		return insertApproval(ctx, a, id, ap)
	}
	res, _, err := settle(ctx, a, in, recorded.approvals, []approval{ap}, now, content, breakGlass, func(*Review) error {
		if err := record(); err != nil {
			return err
		}
		_, err := a.tx.ExecContext(ctx, `UPDATE change_sets SET state = 'applied' WHERE id = ?`, id)
		return err
	})
	if err != nil || res == settleApplied {
		return err
	}
	if res == settleSigning {
		// Approved: the manifest waits for the signatures of the voters (plans/23, SignManifest).
		if _, err := a.tx.ExecContext(ctx, `UPDATE change_sets SET state = 'approved' WHERE id = ?`, id); err != nil {
			return err
		}
	}
	// Not yet applied: the approval waits with the change set (settle rolled the operations back).
	return record()
}

// verifyRootApproval checks a break-glass approval (ADR-0035): signed by the offline root key of the current
// manifest (purpose break-glass), for the same change set, base revision and effects as the approval of the owner,
// without a user. The approver must be an active owner.
func verifyRootApproval(ctx context.Context, a *apply, in *csInput, ap approval, root *signv1.Signed) error {
	var raw []byte
	if err := a.tx.QueryRowContext(ctx, `SELECT signed FROM manifests WHERE network_id = ? ORDER BY version DESC LIMIT 1`,
		in.net.id).Scan(&raw); err != nil {
		return err
	}
	signedM, m := &signv1.Signed{}, &signv1.Manifest{}
	if err := proto.Unmarshal(raw, signedM); err != nil {
		return err
	}
	if err := proto.Unmarshal(signedM.GetBody(), m); err != nil {
		return err
	}
	if len(m.GetRootPubkey()) == 0 {
		return reject("break-glass: the network has no offline root")
	}
	if err := sign.VerifyAll(sign.PurposeBreakGlass, root, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: m.GetRootPubkey()}); err != nil {
		return reject("break-glass: signature of the offline root: %v", err)
	}
	body := &raftv1.Approval{}
	if err := proto.Unmarshal(root.GetBody(), body); err != nil {
		return reject("break-glass: malformed root approval")
	}
	switch {
	case body.GetUserId() != "":
		return reject("break-glass: the root approval has a user")
	case !bytes.Equal(body.GetChangeSetHash(), in.hash[:]) || body.GetBaseRevision() != in.cs.GetBaseRevision() ||
		!bytes.Equal(body.GetEffectsHash(), ap.body.GetEffectsHash()):
		return reject("break-glass: the root approval is for another change set, base revision or effects")
	case body.GetDecision() != raftv1.Approval_DECISION_APPROVE || ap.body.GetDecision() != raftv1.Approval_DECISION_APPROVE:
		return reject("break-glass: the decision is not approve")
	}
	if err := checkBreakGlassReason(ctx, a, in.net.id, body); err != nil { // plan 47 §7.3
		return err
	}
	roles, err := userRoles(ctx, a, ap.user)
	if err != nil {
		return err
	}
	var state string
	if err := a.tx.QueryRowContext(ctx, `SELECT state FROM users WHERE id = ?`, ap.user).Scan(&state); err != nil {
		return err
	}
	if !roles["owner"] || state != "active" {
		return reject("break-glass: only an active owner can use the offline root")
	}
	return nil
}

func cs(s *signv1.Signed) *raftv1.ChangeSet {
	c := &raftv1.ChangeSet{}
	_ = proto.Unmarshal(s.GetBody(), c)
	return c
}

type recordedSet struct {
	approvals []approval
	signed    []*signv1.Signed
}

// recordedApprovals returns the approvals of a proposed change set, in the order of their users.
func recordedApprovals(ctx context.Context, a *apply, in *csInput, id string) (*recordedSet, error) {
	rows, err := a.tx.QueryContext(ctx, `SELECT signed FROM change_set_approvals WHERE change_set_id = ? AND decision = 'approve'
		ORDER BY user_id`, id)
	if err != nil {
		return nil, err
	}
	var raws [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return nil, err
		}
		raws = append(raws, raw)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := &recordedSet{}
	for i, raw := range raws {
		s := &signv1.Signed{}
		if err := proto.Unmarshal(raw, s); err != nil {
			return nil, err
		}
		// The approval was checked when it was recorded; its device must still be active to count.
		ap, err := verifyApproval(ctx, a, in, i, s)
		if err != nil {
			return nil, err
		}
		out.approvals = append(out.approvals, ap)
		out.signed = append(out.signed, s)
	}
	return out, nil
}

// checkDecider checks the user of a decision on the change set of another user (F17 of the security review): an
// active owner or admin (the roles that count as approvers, fourEyesBefore), and for a rejection of risk medium or
// higher a step-up, as for an approval. The author can withdraw the own proposal. The check applies when all nodes
// have it.
func checkDecider(ctx context.Context, a *apply, in *csInput, ap approval, now int64) error {
	if ap.user == in.author {
		return nil
	}
	var state string
	if err := a.tx.QueryRowContext(ctx, `SELECT state FROM users WHERE id = ?`, ap.user).Scan(&state); err != nil {
		return err
	}
	roles, err := userRoles(ctx, a, ap.user)
	if err != nil {
		return err
	}
	if state != "active" || !(roles["owner"] || roles["admin"]) {
		return reject("a decision on the change set of another user needs an active user with the role owner or admin")
	}
	if ap.body.GetDecision() != raftv1.Approval_DECISION_REJECT {
		// The owner rule (plan 44 §3.2): with two or more owners, the approval of an admin does not count.
		second, err := ownerRule(ctx, a, in.net.id, in.cs.GetOperations())
		if err != nil {
			return err
		}
		if second && !roles["owner"] {
			return reject("this change needs a second owner: the approval of a user without the role owner does not count")
		}
		return nil // settle checks the step-up of an approval
	}
	risk, err := currentRisk(ctx, a, in, now)
	if err != nil {
		return err
	}
	if risk < RiskMedium {
		return nil
	}
	if ap.body.GetSession() == nil {
		return reject("the rejection of a change set of risk %v needs a step-up (magrathea login -step-up)", risk)
	}
	if err := verifySession(ctx, a, ap.body.GetSession(), ap.user, ap.device, now, true); err != nil {
		if r := asRejection(err); r != nil {
			return reject("the rejection of a change set of risk %v needs a step-up: %s", risk, r.reason)
		}
		return err
	}
	return nil
}

// currentRisk is the risk class of a proposed change set now: its operations run and roll back. A change set whose
// operations are rejected now has the risk critical (the safe default).
func currentRisk(ctx context.Context, a *apply, in *csInput, now int64) (Risk, error) {
	roles, err := authorRoles(ctx, a, in)
	if err != nil {
		return 0, err
	}
	if _, err := a.tx.ExecContext(ctx, `SAVEPOINT risk`); err != nil {
		return 0, err
	}
	c := &changeSet{apply: a, net: in.net, id: in.cs.GetId(), author: in.author, roles: roles, now: now, revision: in.current + 1,
		proposer: in.proposer, document: len(in.cs.GetDocumentHash()) > 0}
	rv, _, _, runErr := c.runOperations(ctx, in.cs.GetOperations())
	if _, err := a.tx.ExecContext(ctx, `ROLLBACK TO risk`); err != nil {
		return 0, err
	}
	if _, err := a.tx.ExecContext(ctx, `RELEASE risk`); err != nil {
		return 0, err
	}
	if runErr != nil {
		if asRejection(runErr) != nil {
			return RiskCritical, nil
		}
		return 0, runErr
	}
	return rv.Risk, nil
}
