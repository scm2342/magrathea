package fsm

import (
	"context"
	"database/sql"
	"errors"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

// applyProposeChangeSet records a change set with the approvals of its author (plans/19). If they are sufficient
// for its risk class, the change set is applied at once (as ApplyChangeSet version 2); else it waits as proposed
// for more approvals (ApproveChangeSet). The step-up of each approval is checked with the time of this command.
func applyProposeChangeSet(ctx context.Context, a *apply) error {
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
	in, err := verifyChangeSet(ctx, a, net, p.GetChangeSet(), now, a.env.GetSigner())
	if err != nil {
		return err
	}
	approvals, err := verifyApprovals(ctx, a, in, p.GetApprovals())
	if err != nil {
		return err
	}
	applied, rv, err := settle(ctx, a, in, nil, approvals, now, a.env.GetPayload(), func(rv *Review) error {
		return insertChangeSet(ctx, a, in, "applied", rv.Effects.Hash(), approvals)
	})
	if err != nil || applied {
		return err
	}
	return insertChangeSet(ctx, a, in, "proposed", rv.Effects.Hash(), approvals)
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
	body := &raftv1.Approval{}
	if err := proto.Unmarshal(p.GetApproval().GetBody(), body); err != nil {
		return reject("malformed approval")
	}
	if a.env.GetSigner() != body.GetUserId() {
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
	// The change set again with the rules of version 1 at this time: expiry and base revision (conflict).
	in, err := verifyChangeSet(ctx, a, net, signedCS, now, cs(signedCS).GetAuthorUserId())
	if err != nil {
		return err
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
	if n > 0 {
		return reject("user %s already decided on change set %s", ap.user, id)
	}
	if ap.body.GetDecision() == raftv1.Approval_DECISION_REJECT {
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
	all := append(append([]*signv1.Signed{}, recorded.signed...), p.GetApproval())
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(&raftv1.ApplyChangeSet{ChangeSet: signedCS,
		Approvals: all, TimeMs: now})
	if err != nil {
		return err
	}
	applied, _, err := settle(ctx, a, in, recorded.approvals, []approval{ap}, now, content, func(*Review) error {
		if err := insertApproval(ctx, a, id, ap); err != nil {
			return err
		}
		_, err := a.tx.ExecContext(ctx, `UPDATE change_sets SET state = 'applied' WHERE id = ?`, id)
		return err
	})
	if err != nil || applied {
		return err
	}
	// Not yet sufficient: the approval waits with the proposal (settle rolled the operations back).
	return insertApproval(ctx, a, id, ap)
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
