package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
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
		if sign.VerifyAll(p, s, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}) == nil {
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

// approval is a valid approval of a change set.
type approval struct {
	user, device string
	body         *raftv1.Approval
	signed       []byte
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
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("time_ms not set")
	}
	signedCS := p.GetChangeSet()
	cs := &raftv1.ChangeSet{}
	if err := proto.Unmarshal(signedCS.GetBody(), cs); err != nil {
		return reject("malformed change set")
	}
	author := cs.GetAuthorUserId()
	if a.env.GetSigner() != author {
		return reject("envelope signer %q is not the author", a.env.GetSigner())
	}
	if err := verifyUserSignature(ctx, a, net.id, author, sign.PurposeChangeSet, signedCS); err != nil {
		return err
	}
	if cs.GetVersion() != 1 {
		return reject("change set body version %d unknown", cs.GetVersion())
	}
	if !ids.Valid(ids.ChangeSet, cs.GetId()) || cs.GetNetworkId() != net.id {
		return reject("change set ID %q invalid or for another network", cs.GetId())
	}
	if cs.GetCreatedMs() > now+maxClockSkewMs || cs.GetExpiresMs() <= now {
		return reject("change set is expired or not yet created at time_ms")
	}
	if n := len(cs.GetOperations()); n == 0 || n > maxOperations {
		return reject("change set has %d operations (1 to %d)", n, maxOperations)
	}
	current, prevHash, err := currentRevision(ctx, a, net.id)
	if err != nil {
		return err
	}
	if cs.GetBaseRevision() != current {
		return reject("base revision %d is not the current revision %d: rebase, then approve again", cs.GetBaseRevision(), current)
	}

	// Approvals: the signatures and the change set. The effects and the step-up are checked after the operations.
	csHash := sha256.Sum256(signedCS.GetBody())
	if len(p.GetApprovals()) > maxApprovals {
		return reject("more than %d approvals", maxApprovals)
	}
	var approvals []approval
	seen := map[string]bool{}
	for i, s := range p.GetApprovals() {
		ap := &raftv1.Approval{}
		if err := proto.Unmarshal(s.GetBody(), ap); err != nil {
			return reject("approval %d: malformed", i)
		}
		if err := verifyUserSignature(ctx, a, net.id, ap.GetUserId(), sign.PurposeApproval, s); err != nil {
			if r := asRejection(err); r != nil {
				return reject("approval %d: %s", i, r.reason)
			}
			return err
		}
		device, err := signingDevice(ctx, a, ap.GetUserId(), sign.PurposeApproval, s)
		if err != nil {
			return err
		}
		switch {
		case ap.GetVersion() != 1:
			return reject("approval %d: body version %d unknown", i, ap.GetVersion())
		case !bytes.Equal(ap.GetChangeSetHash(), csHash[:]) || ap.GetBaseRevision() != cs.GetBaseRevision():
			return reject("approval %d: for another change set or base revision", i)
		case ap.GetDecision() != raftv1.Approval_DECISION_APPROVE:
			return reject("approval %d: decision is not approve", i)
		case seen[ap.GetUserId()]:
			return reject("approval %d: user %s approved twice", i, ap.GetUserId())
		}
		seen[ap.GetUserId()] = true
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(s)
		if err != nil {
			return err
		}
		approvals = append(approvals, approval{user: ap.GetUserId(), device: device, body: ap, signed: raw})
	}
	if !seen[author] {
		return reject("the author did not approve the change set")
	}

	// The operations and the review (effects, risk class).
	roles, err := userRoles(ctx, a, author)
	if err != nil {
		return err
	}
	// Four-eyes uses the state before the change: else a change that removes the second admin would pass alone.
	fourEyes, err := fourEyesBefore(ctx, a, net.id, approvals)
	if err != nil {
		return err
	}
	c := &changeSet{apply: a, net: net, id: cs.GetId(), author: author, roles: roles, now: now, revision: current + 1}
	rv, undo, reversible, err := c.runOperations(ctx, cs.GetOperations())
	if err != nil {
		return err
	}
	if err := checkApprovals(ctx, a, rv, approvals, fourEyes, now); err != nil {
		return err
	}

	// Records: the change set (with its effects hash), its approvals and the revision; the version flag.
	effects := rv.Effects.Hash()
	signedRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(signedCS)
	if err != nil {
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO change_sets VALUES (?, ?, ?, ?, 'applied', ?, ?, ?, ?, ?)`,
		cs.GetId(), net.id, cs.GetBaseRevision(), author, effects[:], signedRaw, csHash[:], cs.GetCreatedMs(),
		cs.GetExpiresMs()); err != nil {
		return err
	}
	for _, ap := range approvals {
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO change_set_approvals VALUES (?, ?, 'approve', ?, ?)`,
			cs.GetId(), ap.user, ap.signed, ap.body.GetTimeMs()); err != nil {
			return err
		}
	}
	var undoRaw []byte
	if reversible {
		undoRaw, err = proto.MarshalOptions{Deterministic: true}.Marshal(&raftv1.OperationList{Operations: undo})
		if err != nil {
			return err
		}
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO revisions VALUES (?, ?, ?, ?, ?, ?, ?)`, net.id, c.revision, cs.GetId(),
		RevisionHash(net.id, c.revision, prevHash, a.env.GetPayload()), prevHash, now, undoRaw); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE networks SET min_change_set_version = 2 WHERE id = ?`, net.id)
	return err
}

// fourEyes is the four-eyes state before the operations of a change set (plans/19).
type fourEyes struct {
	required  bool // the network has two or more active owners or admins
	approvers int  // approvals of active owners or admins
}

func fourEyesBefore(ctx context.Context, a *apply, networkID string, approvals []approval) (fourEyes, error) {
	n, err := admins(ctx, a, networkID)
	if err != nil {
		return fourEyes{}, err
	}
	f := fourEyes{required: n >= 2}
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
	}
	return f, nil
}

// checkApprovals checks the approvals against the review (plans/19): each approval signs the effects that the FSM
// calculated; a class medium or higher needs a valid step-up session for each approval; high and critical need a
// second active owner or admin when the network had two or more of them before the change.
func checkApprovals(ctx context.Context, a *apply, rv *Review, approvals []approval, f fourEyes, now int64) error {
	effects := rv.Effects.Hash()
	for i, ap := range approvals {
		if !bytes.Equal(ap.body.GetEffectsHash(), effects[:]) {
			return reject("approval %d: the effects of the change set changed: review it again", i)
		}
		if rv.Risk >= RiskMedium {
			if ap.body.GetSession() == nil {
				return reject("approval %d: risk %v needs a step-up (magrathea login -step-up)", i, rv.Risk)
			}
			if err := verifySession(ctx, a, ap.body.GetSession(), ap.user, ap.device, now, true); err != nil {
				if r := asRejection(err); r != nil {
					return reject("approval %d: risk %v needs a step-up: %s", i, rv.Risk, r.reason)
				}
				return err
			}
		}
	}
	if rv.Risk >= RiskHigh && f.required && f.approvers < 2 {
		return reject("risk %v: needs the approval of a second owner or admin (four-eyes)", rv.Risk)
	}
	return nil
}
