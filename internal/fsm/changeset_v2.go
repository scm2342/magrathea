package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"slices"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// changeSetVersion returns the lowest version of ApplyChangeSet that the network accepts (plans/19).
func changeSetVersion(ctx context.Context, a *apply, networkID string) (int, error) {
	var v int
	err := a.tx.QueryRowContext(ctx, `SELECT min_change_set_version FROM networks WHERE id = ?`, networkID).Scan(&v)
	return v, err
}

// signingDevice returns the active device of the user whose signing key signed s.
func signingDevice(ctx context.Context, a *apply, userID string, p sign.Purpose, s *signv1.Signed) (string, error) {
	rows, err := a.tx.QueryContext(ctx, `SELECT id, signing_pubkey FROM devices WHERE owner_user_id = ? AND state = 'active'
		ORDER BY id`, userID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var key []byte
		if err := rows.Scan(&id, &key); err != nil {
			return "", err
		}
		if sign.VerifyAll(p, s, sign.DeviceKey(key)) == nil {
			return id, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return "", reject("no active device of user %s signed", userID)
}

// admins returns the number of active users with the role owner or admin (four-eyes, plans/19).
func admins(ctx context.Context, a *apply, networkID string) (int, error) {
	var n int
	err := a.tx.QueryRowContext(ctx, `SELECT count(DISTINCT u.id) FROM users u JOIN user_roles r ON r.user_id = u.id
		WHERE u.network_id = ? AND u.state = 'active' AND r.role IN ('owner', 'admin')`, networkID).Scan(&n)
	return n, err
}

// actingAdmins returns the number of active users with the role owner or admin that acts (plan 47 §7).
func actingAdmins(ctx context.Context, a *apply, networkID string) (int, error) {
	var n int
	err := a.tx.QueryRowContext(ctx, `SELECT count(DISTINCT u.id) FROM users u JOIN acting_roles r ON r.user_id = u.id
		WHERE u.network_id = ? AND u.state = 'active' AND r.role IN ('owner', 'admin')`, networkID).Scan(&n)
	return n, err
}

// onlyConfirmations reports whether the change set has only confirmations of an access review (operation 94).
func onlyConfirmations(cs *raftv1.ChangeSet) bool {
	for _, op := range cs.GetOperations() {
		if op.GetConfirmAccessEntry() == nil {
			return false
		}
	}
	return len(cs.GetOperations()) > 0
}

// owners returns the number of active users with the role owner (the owner rule, plan 44 §3.2).
func owners(ctx context.Context, a *apply, networkID string) (int, error) {
	var n int
	err := a.tx.QueryRowContext(ctx, `SELECT count(DISTINCT u.id) FROM users u JOIN user_roles r ON r.user_id = u.id
		WHERE u.network_id = ? AND u.state = 'active' AND r.role = 'owner'`, networkID).Scan(&n)
	return n, err
}

// approval is a valid approval of a change set.
type approval struct {
	user, device string
	body         *raftv1.Approval
	signed       []byte
}

// csInput is a change set whose signatures, content and base revision are verified, with its verified approvals.
type csInput struct {
	net      *network
	signed   *signv1.Signed
	cs       *raftv1.ChangeSet
	hash     [32]byte
	author   string
	current  uint64
	prevHash []byte
	// A change set of a network document (plan 43 §8.3): the canonical document and its parsed form; nil: none.
	document []byte
	doc      *netdoc.Document
	// A change set of a proposer (plan 43 §6): author is the proposer ID; its object types.
	proposer      bool
	proposerTypes []string
}

// verifyChangeSet checks a signed change set of the envelope signer at time now (plans/19, the rules of version 1):
// the signature of a device of the author, the content, the expiry and the base revision (the current revision).
func verifyChangeSet(ctx context.Context, a *apply, net *network, signedCS *signv1.Signed, now int64, signer string) (*csInput, error) {
	return verifyChangeSetBase(ctx, a, net, signedCS, now, signer, true)
}

// verifyChangeSetBase is verifyChangeSet; without checkBase, an older base revision is permitted (the rejection of a
// proposal in conflict: it changes nothing in the state).
func verifyChangeSetBase(ctx context.Context, a *apply, net *network, signedCS *signv1.Signed, now int64, signer string,
	checkBase bool) (*csInput, error) {
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(signedCS.GetBody(), cs); err != nil {
		return nil, reject("malformed change set")
	}
	author := cs.GetAuthorUserId()
	var prop *proposerRow
	if cs.GetProposerId() != "" { // plan 43 §6: the author is a proposer
		var err error
		if prop, err = verifyProposerChangeSet(ctx, a, net, cs, signedCS, now, signer); err != nil {
			return nil, err
		}
		author = prop.id
	} else {
		if signer != author {
			return nil, reject("envelope signer %q is not the author", signer)
		}
		if err := verifyUserSignature(ctx, a, net.id, author, sign.PurposeChangeSet, signedCS); err != nil {
			return nil, err
		}
	}
	if cs.GetVersion() != 1 {
		return nil, reject("change set body version %d unknown", cs.GetVersion())
	}
	if !ids.Valid(ids.ChangeSet, cs.GetId()) || cs.GetNetworkId() != net.id {
		return nil, reject("change set ID %q invalid or for another network", cs.GetId())
	}
	if cs.GetCreatedMs() > now+maxClockSkewMs || cs.GetExpiresMs() <= now {
		return nil, reject("change set is expired or not yet created at time_ms")
	}
	if n := len(cs.GetOperations()); n == 0 || n > maxOperations {
		return nil, reject("change set has %d operations (1 to %d)", n, maxOperations)
	}
	current, prevHash, err := currentRevision(ctx, a, net.id)
	if err != nil {
		return nil, err
	}
	if checkBase && cs.GetBaseRevision() != current {
		return nil, reject("base revision %d is not the current revision %d: rebase, then approve again", cs.GetBaseRevision(), current)
	}
	in := &csInput{net: net, signed: signedCS, cs: cs, hash: sha256.Sum256(signedCS.GetBody()), author: author,
		current: current, prevHash: prevHash}
	if prop != nil {
		in.proposer, in.proposerTypes = true, prop.types
	}
	return in, nil
}

// verifyApproval checks the signature and the content of an approval of in (not the effects and the step-up: they
// need the operations). The decision can be approve or reject.
func verifyApproval(ctx context.Context, a *apply, in *csInput, i int, s *signv1.Signed) (approval, error) {
	ap := &raftv1.Approval{}
	if err := proto.Unmarshal(s.GetBody(), ap); err != nil {
		return approval{}, reject("approval %d: malformed", i)
	}
	if err := verifyUserSignature(ctx, a, in.net.id, ap.GetUserId(), sign.PurposeApproval, s); err != nil {
		if r := asRejection(err); r != nil {
			return approval{}, reject("approval %d: %s", i, r.reason)
		}
		return approval{}, err
	}
	device, err := signingDevice(ctx, a, ap.GetUserId(), sign.PurposeApproval, s)
	if err != nil {
		return approval{}, err
	}
	switch {
	case ap.GetVersion() != 1:
		return approval{}, reject("approval %d: body version %d unknown", i, ap.GetVersion())
	case !bytes.Equal(ap.GetChangeSetHash(), in.hash[:]) || ap.GetBaseRevision() != in.cs.GetBaseRevision():
		return approval{}, reject("approval %d: for another change set or base revision", i)
	case ap.GetDecision() != raftv1.Approval_DECISION_APPROVE && ap.GetDecision() != raftv1.Approval_DECISION_REJECT:
		return approval{}, reject("approval %d: decision %v", i, ap.GetDecision())
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(s)
	if err != nil {
		return approval{}, err
	}
	return approval{user: ap.GetUserId(), device: device, body: ap, signed: raw}, nil
}

// verifyApprovals checks the approvals of a new change set: each is an approval (not a rejection), each user once,
// and the author approved.
func verifyApprovals(ctx context.Context, a *apply, in *csInput, signed []*signv1.Signed) ([]approval, error) {
	if len(signed) > maxApprovals {
		return nil, reject("more than %d approvals", maxApprovals)
	}
	var out []approval
	seen := map[string]bool{}
	for i, s := range signed {
		ap, err := verifyApproval(ctx, a, in, i, s)
		if err != nil {
			return nil, err
		}
		switch {
		case ap.body.GetDecision() != raftv1.Approval_DECISION_APPROVE:
			return nil, reject("approval %d: decision is not approve", i)
		case seen[ap.user]:
			return nil, reject("approval %d: user %s approved twice", i, ap.user)
		}
		seen[ap.user] = true
		out = append(out, ap)
	}
	if !seen[in.author] {
		return nil, reject("the author did not approve the change set")
	}
	return out, nil
}

// settleResult is the result of settle.
type settleResult int

const (
	settleWaiting settleResult = iota // the approvals are not sufficient: the change set waits as proposed
	settleApplied                     // applied as a new revision
	settleSigning                     // approved; the manifest waits for the signatures of the voters
)

// settle runs the operations of in, checks the approvals (fresh: the effects and the step-up at now; recorded: the
// effects, their step-up was checked when they were recorded), and applies the change set as a new revision when
// the approvals are sufficient (plans/19). Else the operations are rolled back. content is the payload of the
// revision hash; record writes the change set before the revision (the revision refers to it). When the approvals
// are sufficient, but the manifest of the change set waits for the signatures of the voters (plans/23), the
// operations are also rolled back, and the result is settleSigning.
func settle(ctx context.Context, a *apply, in *csInput, recorded, fresh []approval, now int64, content []byte,
	breakGlass bool, record func(*Review) error) (settleResult, *Review, error) {
	all := append(append([]approval{}, recorded...), fresh...)
	// Four-eyes uses the state before the change: else a change that removes the second admin would pass alone.
	fe, err := fourEyesBefore(ctx, a, in.net.id, in.author, all)
	if err != nil {
		return settleWaiting, nil, err
	}
	// S-217 (SR-2026-12-09b): the confirmations of an access review need no second approver when no other owner or
	// admin acts (the review lapsed them): else only break-glass could bring the roles back.
	if fe.required && onlyConfirmations(in.cs) {
		n, err := actingAdmins(ctx, a, in.net.id)
		if err != nil {
			return settleWaiting, nil, err
		}
		if n < 2 {
			fe.required = false
		}
	}
	second, err := ownerRule(ctx, a, in.net.id, in.cs.GetOperations()) // plan 44 §3.2: the state before the change
	if err != nil {
		return settleWaiting, nil, err
	}
	roles, err := authorRoles(ctx, a, in)
	if err != nil {
		return settleWaiting, nil, err
	}
	// The approval requirements before the change (plan 50; without a table, the rules of plans/19 and the step-up
	// settings of questions 133 and 141): a change that makes them weaker needs them too.
	table, err := ApprovalTable(ctx, a.tx, in.net.id)
	if err != nil {
		return settleWaiting, nil, err
	}
	guard, problemsBefore, err := guardBefore(ctx, a, in.net.id, in.cs.GetOperations(), table, breakGlass)
	if err != nil {
		return settleWaiting, nil, err
	}
	// S-167: without the gate, the rules of release 0.37 (the replicas of a cluster in an upgrade must give the same
	// result): no step-up below medium, each-change for all approvals, the passkey of the policy (the settings
	// before the change), and two approvals of owners or admins for four-eyes.
	gate, err := gateOpen(ctx, a, featureApprovals)
	if err != nil {
		return settleWaiting, nil, err
	}
	policy, err := stepUpPolicy(ctx, a.tx, in.net.id)
	if err != nil {
		return settleWaiting, nil, err
	}
	eachOn, err := stepUpEachChange(ctx, a.tx, in.net.id)
	if err != nil {
		return settleWaiting, nil, err
	}
	// Plan 43 §7: a managed object type (the scopes before the change); break-glass passes.
	managed := ""
	if !breakGlass {
		if managed, err = managedViolation(ctx, a.tx, in); err != nil {
			return settleWaiting, nil, err
		}
	}
	if _, err := a.tx.ExecContext(ctx, `SAVEPOINT settle`); err != nil {
		return settleWaiting, nil, err
	}
	c := &changeSet{apply: a, net: in.net, id: in.cs.GetId(), author: in.author, roles: roles, now: now, revision: in.current + 1,
		breakGlass: breakGlass, document: in.doc != nil, proposer: in.proposer}
	rv, undo, reversible, err := c.runOperations(ctx, in.cs.GetOperations())
	if err != nil {
		return settleWaiting, nil, err
	}
	if in.doc != nil { // plan 43 §8.3: the state after the operations is the document
		if err := checkDocument(ctx, a, in); err != nil {
			return settleWaiting, nil, err
		}
	}
	if guard { // plan 50 §5: only break-glass applies a change set after which a class can not be met
		if err := guardAfter(ctx, a, in.net.id, in.cs.GetOperations(), problemsBefore); err != nil {
			r := asRejection(err)
			if r == nil {
				return settleWaiting, nil, err
			}
			rv.Guard = r.reason
		}
	}
	if managed != "" {
		rv.Guard = managed
	}
	req := tableRequirement(table, in.cs.GetOperations(), rv.Risk) // the table before the change
	level := func(ap approval) string {
		if ap.user == in.author {
			return req.GetStepUp()
		}
		return req.GetApproverStepUp()
	}
	if in.proposer { // S-303: a human takes the place of the author; the state machine can not say which approval
		fixes045, err := gateOpen(ctx, a, featureFixes045)
		if err != nil {
			return settleWaiting, nil, err
		}
		if fixes045 {
			strong := req.GetStepUp()
			if stepUpOrder[req.GetApproverStepUp()] > stepUpOrder[strong] {
				strong = req.GetApproverStepUp()
			}
			level = func(approval) string { return strong }
		}
	}
	each := func(ap approval) bool { return level(ap) == StepUpEachChange }
	if !gate {
		level = func(approval) string {
			switch {
			case rv.Risk < RiskMedium:
				return StepUpNone
			case passkeyPolicy(policy, rv.Risk):
				return StepUpPasskey
			}
			return StepUpLogin
		}
		each = func(approval) bool { return eachOn }
	}
	effects := rv.Effects.Hash()
	for i, ap := range all {
		if !bytes.Equal(ap.body.GetEffectsHash(), effects[:]) {
			return settleWaiting, nil, reject("approval %d: the effects of the change set changed: review it again", i)
		}
	}
	if err := humanApprovals(ctx, a, in, fresh, now, each); err != nil {
		return settleWaiting, nil, err
	}
	for i, ap := range fresh {
		need := level(ap)
		if stepUpOrder[need] < stepUpOrder[StepUpLogin] {
			continue
		}
		// A passkey assertion over the approval (F21) is the step-up of this approval: a session is signed by a
		// node, the assertion by the passkey of the user.
		asserted := false
		if len(ap.body.GetWebauthnAssertion()) > 0 {
			if err := checkPasskeyAssertion(ctx, a, ap); err != nil {
				if r := asRejection(err); r != nil {
					return settleWaiting, nil, reject("approval %d: %s", i, r.reason)
				}
				return settleWaiting, nil, err
			}
			asserted = true
		}
		if ap.body.GetSession() == nil {
			return settleWaiting, nil, reject("approval %d: risk %v needs a step-up (magrathea login -step-up)", i, rv.Risk)
		}
		if err := verifySession(ctx, a, ap.body.GetSession(), ap.user, ap.device, now, !asserted); err != nil {
			if r := asRejection(err); r != nil {
				return settleWaiting, nil, reject("approval %d: risk %v needs a step-up: %s", i, rv.Risk, r.reason)
			}
			return settleWaiting, nil, err
		}
		if need == StepUpPasskey && !asserted {
			if err := checkPasskeyAssertion(ctx, a, ap); err != nil {
				if r := asRejection(err); r != nil {
					return settleWaiting, nil, reject("approval %d: %s", i, r.reason)
				}
				return settleWaiting, nil, err
			}
		}
	}
	needed, ownersOnly := neededApprovers(req, rv.Risk, fe)
	others := fe.others
	if ownersOnly {
		others = fe.otherOwners
	}
	// A change set applies only with the approval of its author (plans/22: a proposal without approvals waits for
	// the author; another admin can not apply it alone). Break-glass (ADR-0035): a root approval replaces the second
	// owner or admin.
	authorApproved := slices.ContainsFunc(all, func(ap approval) bool { return ap.user == in.author })
	if in.proposer { // plan 43 §6.4: the first approval of an owner or admin takes the place of the author
		authorApproved = others >= 1
		others = max(others-1, 0)
	}
	fourEyesMet := others >= needed
	if !gate {
		fourEyesMet = !(rv.Risk >= RiskHigh && fe.required && fe.approvers < 2)
	}
	sufficient := rv.Guard == "" && authorApproved && (fourEyesMet || breakGlass) &&
		!(second && fe.owners < 2 && !breakGlass) &&
		!(rv.GatekeeperOwner && fe.owners < 1 && !breakGlass) && // plan 79 §4.7 (G-10): an owner as the author or an approver
		!(rv.OtherApprover && others < 1 && !breakGlass) // plan 79 §4.7 (G-11): the own device needs a second person
	if !sufficient || c.signing {
		_, err := a.tx.ExecContext(ctx, `ROLLBACK TO settle`)
		if err == nil {
			_, err = a.tx.ExecContext(ctx, `RELEASE settle`)
		}
		if sufficient {
			return settleSigning, rv, err
		}
		return settleWaiting, rv, err
	}
	if _, err := a.tx.ExecContext(ctx, `RELEASE settle`); err != nil {
		return settleWaiting, nil, err
	}
	if err := record(rv); err != nil {
		return settleWaiting, nil, err
	}
	if in.doc != nil {
		if err := recordDocument(ctx, a, in); err != nil {
			return settleWaiting, nil, err
		}
	}
	if err := startRollout(ctx, a, in, rv, now); err != nil {
		return settleWaiting, nil, err
	}
	var undoRaw []byte
	if reversible {
		undoRaw, err = proto.MarshalOptions{Deterministic: true}.Marshal(&raftv1.OperationList{Operations: undo})
		if err != nil {
			return settleWaiting, nil, err
		}
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO revisions VALUES (?, ?, ?, ?, ?, ?, ?)`, in.net.id, in.current+1,
		in.cs.GetId(), RevisionHash(in.net.id, in.current+1, in.prevHash, content), in.prevHash, now, undoRaw); err != nil {
		return settleWaiting, nil, err
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE networks SET min_change_set_version = 2 WHERE id = ?`, in.net.id)
	return settleApplied, rv, err
}

// insertChangeSet records a change set with its effects hash, and its approvals.
func insertChangeSet(ctx context.Context, a *apply, in *csInput, state string, effects [32]byte, approvals []approval) error {
	signedRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(in.signed)
	if err != nil {
		return err
	}
	author, proposer := sql.NullString{String: in.author, Valid: !in.proposer}, sql.NullString{}
	if in.proposer {
		proposer = sql.NullString{String: in.author, Valid: true}
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO change_sets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.cs.GetId(), in.net.id, in.cs.GetBaseRevision(), author, state, effects[:], signedRaw, in.hash[:],
		in.cs.GetCreatedMs(), in.cs.GetExpiresMs(), nullBytes(in.document), proposer); err != nil {
		return err
	}
	if state == "proposed" { // release 0.33 (plan 41 §2.3): it waits for more approvals
		if err := webhookEvent(ctx, a, in.net.id, EventChangeProposed, in.cs.GetCreatedMs(), "",
			WebhookObject{Type: "change_set", ID: in.cs.GetId(), Verified: true},
			WebhookObject{Type: map[bool]string{true: "proposer", false: "user"}[in.proposer], ID: in.author, Verified: true}); err != nil {
			return err
		}
	}
	for _, ap := range approvals {
		if err := insertApproval(ctx, a, in.cs.GetId(), ap); err != nil {
			return err
		}
	}
	return nil
}

func insertApproval(ctx context.Context, a *apply, changeSetID string, ap approval) error {
	decision := "approve"
	if ap.body.GetDecision() == raftv1.Approval_DECISION_REJECT {
		decision = "reject"
	}
	_, err := a.tx.ExecContext(ctx, `INSERT INTO change_set_approvals VALUES (?, ?, ?, ?, ?)`,
		changeSetID, ap.user, decision, ap.signed, ap.body.GetTimeMs())
	return err
}

// applyChangeSetV2 applies a change set with the rules of plans/19: the checks of version 1, plus the effects
// (each approval signs the effects hash that the FSM calculates), the risk class, the step-up of each approval of a
// class medium or higher, and four-eyes for high and critical when the network has two or more active owners or
// admins. After the first version-2 change set, the network refuses version 1.
func applyChangeSetV2(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	p := &raftv1.ApplyChangeSet{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed ApplyChangeSet")
	}
	if p.GetTimeMs() <= 0 {
		return reject("time_ms not set")
	}
	if err := a.fresh(p.GetTimeMs()); err != nil {
		return err
	}
	in, err := verifyChangeSet(ctx, a, net, p.GetChangeSet(), p.GetTimeMs(), a.env.GetSigner())
	if err != nil {
		return err
	}
	if err := withoutDocument(ctx, a, in); err != nil {
		return err
	}
	approvals, err := verifyApprovals(ctx, a, in, p.GetApprovals())
	if err != nil {
		return err
	}
	res, rv, err := settle(ctx, a, in, nil, approvals, p.GetTimeMs(), a.env.GetPayload(), false, func(rv *Review) error {
		return insertChangeSet(ctx, a, in, "applied", rv.Effects.Hash(), approvals)
	})
	switch {
	case err != nil:
		return err
	case res == settleSigning:
		return insertChangeSet(ctx, a, in, "approved", rv.Effects.Hash(), approvals)
	case res != settleApplied && rv.Guard != "":
		return reject("%s", rv.Guard)
	case res != settleApplied:
		if second, err := ownerRule(ctx, a, in.net.id, in.cs.GetOperations()); err != nil {
			return err
		} else if second {
			return reject("risk %v: this change needs a second owner", rv.Risk)
		}
		return reject("risk %v: needs the approval of a second owner or admin (four-eyes)", rv.Risk)
	}
	return nil
}

// fourEyes is the four-eyes state before the operations of a change set (plans/19).
type fourEyes struct {
	required  bool // the network has two or more active owners or admins
	approvers int  // approvals of active owners or admins
	owners    int  // approvals of active owners (the owner rule, plan 44 §3.2)
	// The approvals of active owners or admins other than the author, and of owners other than the author, and the
	// active owners of the network (plan 50).
	others, otherOwners, networkOwners int
}

func fourEyesBefore(ctx context.Context, a *apply, networkID, author string, approvals []approval) (fourEyes, error) {
	n, err := admins(ctx, a, networkID)
	if err != nil {
		return fourEyes{}, err
	}
	no, err := owners(ctx, a, networkID)
	if err != nil {
		return fourEyes{}, err
	}
	f := fourEyes{required: n >= 2, networkOwners: no}
	for _, ap := range approvals {
		var state string
		if err := a.tx.QueryRowContext(ctx, `SELECT state FROM users WHERE id = ?`, ap.user).Scan(&state); err != nil {
			return fourEyes{}, err
		}
		roles, err := userRoles(ctx, a, ap.user)
		if err != nil {
			return fourEyes{}, err
		}
		if state == "active" && (roles["owner"] || roles["admin"]) {
			f.approvers++
		}
		if state == "active" && roles["owner"] {
			f.owners++
		}
		if state == "active" && ap.user != author && (roles["owner"] || roles["admin"]) {
			f.others++
		}
		if state == "active" && ap.user != author && roles["owner"] {
			f.otherOwners++
		}
	}
	return f, nil
}

// humanApprovals checks the approvals of a proposal with an origin (an MCP proposal, plans/22) at each risk class
// (F31 of the security review): a step-up for this change set (the password and TOTP, or a passkey, of a human). A
// process of the user (an AI agent with a shell) has the session file, but not these factors. The check applies
// when all nodes have it.
func humanApprovals(ctx context.Context, a *apply, in *csInput, fresh []approval, now int64, each func(approval) bool) error {
	for i, ap := range fresh {
		if ap.body.GetDecision() != raftv1.Approval_DECISION_APPROVE {
			continue
		}
		// Question 141 and plan 50: a step-up for this change set (the requirement before the change set), also
		// without an origin.
		if in.cs.GetOrigin() == "" && !each(ap) {
			continue
		}
		why := fmt.Sprintf("the approval of a proposal from %q", in.cs.GetOrigin())
		if in.cs.GetOrigin() == "" {
			why = "this change set (the approval requirements)"
		}
		// A passkey assertion over the approval (F21) is a human factor for this change set too.
		if len(ap.body.GetWebauthnAssertion()) > 0 && checkPasskeyAssertion(ctx, a, ap) == nil {
			continue
		}
		need := why + " needs a step-up for this change set (the CLI asks for the password and the TOTP code)"
		s := ap.body.GetSession()
		if s == nil {
			return reject("approval %d: %s", i, need)
		}
		if err := verifySession(ctx, a, s, ap.user, ap.device, now, true); err != nil {
			if r := asRejection(err); r != nil {
				return reject("approval %d: %s: %s", i, need, r.reason)
			}
			return err
		}
		sess := &signv1.Session{}
		if err := proto.Unmarshal(s.GetBody(), sess); err != nil {
			return reject("approval %d: malformed session", i)
		}
		if !bytes.Equal(sess.GetStepUpChangeSet(), in.hash[:]) {
			return reject("approval %d: %s", i, need)
		}
	}
	return nil
}
