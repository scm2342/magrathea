package fsm

// The access review (release 0.40, plan 47 §7.2, question 424): a generated document of the kind attestation and the
// type access-review. Its text is the list of the users with a role (the generator; a change of the roles makes a new
// version). Its accept_valid_ms is the period (30 to 365 days, default 90 days), counted from the creation of the
// document. In each period an owner confirms each entry (operation 94, high, only owners; an owner does not confirm
// the own entry when the network has two or more owners). At the step after the end of a period and the grace period,
// the roles of each entry that nobody confirmed in it lapse (the state review), except the role owner. Only a
// confirmation brings them back (the review is the control of the owners).

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// featureAccessReview (plan 47 §11): the access review, operation 94 and the lapse of the review.
const featureAccessReview = "check/access-review"

// The period of an access review.
const (
	DefaultReviewPeriod = 90 * 24 * time.Hour
	MinReviewPeriod     = 30 * 24 * time.Hour
	MaxReviewPeriod     = 365 * 24 * time.Hour
)

// accessEntries are the users with a role (not removed, not disabled), sorted by the login.
func accessEntries(ctx context.Context, q querier, networkID string) ([]consent.AccessEntry, map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT u.id, u.login, r.role FROM users u JOIN user_roles r ON r.user_id = u.id
		WHERE u.network_id = ? AND u.deleted_ms IS NULL AND u.state <> 'disabled' ORDER BY u.login, r.role`, networkID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []consent.AccessEntry
	ids := map[string]string{} // login → user ID
	for rows.Next() {
		var id, login, role string
		if err := rows.Scan(&id, &login, &role); err != nil {
			return nil, nil, err
		}
		if len(out) == 0 || out[len(out)-1].Login != login {
			out = append(out, consent.AccessEntry{Login: login})
			ids[login] = id
		}
		out[len(out)-1].Roles = append(out[len(out)-1].Roles, role)
	}
	return out, ids, rows.Err()
}

// checkAccessReview checks the parts of PutDocument of an access review: the gate and the period. The generator
// checks of checkNewTypes apply too (the target network, one document, the own text).
func (c *changeSet) checkAccessReview(ctx context.Context, o *raftv1.PutDocument) error {
	if open, err := gateOpen(ctx, c.apply, featureAccessReview); err != nil {
		return err
	} else if !open {
		return reject("PutDocument: the access review needs release 0.40 on all server nodes")
	}
	if v := o.GetAcceptValidMs(); v != 0 && (v < MinReviewPeriod.Milliseconds() || v > MaxReviewPeriod.Milliseconds()) {
		return reject("PutDocument: the period of an access review is 30 to 365 days")
	}
	if o.GetAcceptValidMs() == 0 {
		o.AcceptValidMs = DefaultReviewPeriod.Milliseconds()
	}
	return nil
}

// reviewDoc is the live access review.
type reviewDoc struct {
	id                     string
	version                uint32
	hash                   []byte
	required               bool
	created, period, grace int64
	closed                 int64 // the periods that the step closed
}

func liveReview(ctx context.Context, q querier, networkID string) (*reviewDoc, error) {
	d := &reviewDoc{}
	// S-218: the periods count from the time of the requirement (or of the last change of the period).
	err := q.QueryRowContext(ctx, `SELECT d.id, d.version, v.hash, d.required, max(d.created_ms, d.required_ms),
		d.accept_valid_ms, d.grace_ms,
		d.review_period FROM documents d JOIN document_versions v ON v.document_id = d.id AND v.version = d.version
		WHERE d.network_id = ? AND d.type = ? AND d.retired_ms IS NULL ORDER BY d.id LIMIT 1`, networkID,
		consent.TypeAccessReview).Scan(&d.id, &d.version, &d.hash, &d.required, &d.created, &d.period, &d.grace, &d.closed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

// confirmAccessEntry is operation 94: an owner confirms an entry of the current version of the access review.
func (c *changeSet) confirmAccessEntry(ctx context.Context, o *raftv1.ConfirmAccessEntry) error {
	if err := c.require([]string{"owner"}, "ConfirmAccessEntry"); err != nil {
		return err
	}
	if open, err := gateOpen(ctx, c.apply, featureAccessReview); err != nil {
		return err
	} else if !open {
		return reject("ConfirmAccessEntry needs release 0.40 on all server nodes")
	}
	d, err := liveReview(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	if d == nil || d.id != o.GetDocumentId() {
		return reject("ConfirmAccessEntry: %s is not the live access review", o.GetDocumentId())
	}
	if string(d.hash) != string(o.GetHash()) {
		return reject("ConfirmAccessEntry: the list of the review changed; read it again")
	}
	entries, ids, err := accessEntries(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(entries, func(e consent.AccessEntry) bool { return ids[e.Login] == o.GetUserId() })
	if i < 0 || !slices.Equal(entries[i].Roles, o.GetRoles()) {
		return reject("ConfirmAccessEntry: user %s with the roles %s is not an entry of the review", o.GetUserId(),
			strings.Join(o.GetRoles(), ", "))
	}
	if o.GetUserId() == c.author {
		n, err := owners(ctx, c.apply, c.net.id)
		if err != nil {
			return err
		}
		if n >= 2 {
			return reject("ConfirmAccessEntry: another owner confirms your own entry")
		}
	}
	at, err := c.confirmationTime(ctx, d, o.GetUserId())
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `INSERT INTO access_confirmations (document_id, version, user_id, roles, confirmed_by, time_ms)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (document_id, version, user_id) DO UPDATE SET roles = excluded.roles,
		confirmed_by = excluded.confirmed_by, time_ms = excluded.time_ms`, d.id, d.version, o.GetUserId(),
		strings.Join(o.GetRoles(), ","), c.author, at); err != nil {
		return err
	}
	return c.endReviewLapse(ctx, o.GetUserId())
}

// confirmationTime is the time of a confirmation for the lapse rule. A confirmation counts for the period and its grace
// period, so a confirmation in the grace period of the period before also counts for that period. When that period
// has no confirmation of the user, the confirmation is late for it: from release 0.44 (the gate check/fixes-0.44;
// S-273, S-294) it gets the last millisecond of that period, so that it does not count for the next period too.
// When that period has a confirmation, the new one is for the current period and keeps its time.
func (c *changeSet) confirmationTime(ctx context.Context, d *reviewDoc, userID string) (int64, error) {
	if open, err := gateOpen(ctx, c.apply, featureFixes044); err != nil || !open || !d.required || d.period <= 0 {
		return c.now, err
	}
	k := (c.now - d.created) / d.period // the current period
	if k < 1 || k-1 < d.closed {
		return c.now, nil // the first period, or the period before is closed (its lapse ran)
	}
	start, end := d.created+(k-1)*d.period, d.created+k*d.period
	if c.now >= end+d.grace {
		return c.now, nil
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM access_confirmations WHERE document_id = ? AND user_id = ?
		AND time_ms >= ? AND time_ms < ?`, d.id, userID, start, end).Scan(&n); err != nil {
		return 0, err
	}
	if n > 0 {
		return c.now, nil
	}
	return end - 1, nil
}

// endReviewLapse ends the lapse of the review of the roles of the user (S-221, SR-2026-12-09b): a role with a
// required attestation that the user did not attest in its current version lapses again (it waits for the
// attestation); each other role acts again.
func (c *changeSet) endReviewLapse(ctx context.Context, userID string) error {
	roles, err := column(ctx, c.tx, `SELECT role FROM role_states WHERE user_id = ? AND state = 'review' ORDER BY role`,
		userID)
	if err != nil {
		return err
	}
	docs, err := liveRoleDocs(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	for _, r := range roles {
		if d := docs[r]; d != nil && d.required {
			if ok, err := attested(ctx, c.tx, d.id, userID, d.hash); err != nil {
				return err
			} else if !ok {
				if err := c.exec(ctx, `UPDATE role_states SET state = 'lapsed', since_ms = ? WHERE user_id = ? AND role = ?`,
					c.now, userID, r); err != nil {
					return err
				}
				continue
			}
		}
		if err := c.exec(ctx, `DELETE FROM role_states WHERE user_id = ? AND role = ?`, userID, r); err != nil {
			return err
		}
	}
	return nil
}

// lapseReviews closes each period of the required access review whose end plus the grace period is before now: the
// roles of each entry without a confirmation in the period lapse (the state review), except the role owner.
func lapseReviews(ctx context.Context, a *apply, networkID string, now int64) ([]WebhookObject, error) {
	if open, err := gateOpen(ctx, a, featureAccessReview); err != nil || !open {
		return nil, err
	}
	d, err := liveReview(ctx, a.tx, networkID)
	if err != nil || d == nil || !d.required || d.period <= 0 {
		return nil, err
	}
	var lapsed []WebhookObject
	for k := d.closed; ; k++ {
		start, end := d.created+k*d.period, d.created+(k+1)*d.period
		if now < end+d.grace {
			break
		}
		entries, ids, err := accessEntries(ctx, a.tx, networkID)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			var n int
			if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM access_confirmations WHERE document_id = ? AND user_id = ?
				AND time_ms >= ? AND time_ms < ?`, d.id, ids[e.Login], start, end+d.grace).Scan(&n); err != nil {
				return nil, err
			}
			if n > 0 {
				continue
			}
			for _, r := range e.Roles {
				if r == "owner" {
					continue // the owners never lapse through a review
				}
				if _, err := a.tx.ExecContext(ctx, `INSERT INTO role_states (user_id, role, state, since_ms) VALUES (?, ?, 'review', ?)
					ON CONFLICT (user_id, role) DO UPDATE SET state = 'review', since_ms = excluded.since_ms`, ids[e.Login], r, now); err != nil {
					return nil, err
				}
				if len(lapsed) < maxWebhookObjects {
					lapsed = append(lapsed, WebhookObject{Type: "user", ID: ids[e.Login], Name: e.Login + " (" + r + ", review)",
						Verified: true})
				}
			}
		}
		if _, err := a.tx.ExecContext(ctx, `UPDATE documents SET review_period = ? WHERE id = ?`, k+1, d.id); err != nil {
			return nil, err
		}
	}
	return lapsed, nil
}
