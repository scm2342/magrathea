package fsm

// The attestation of a role (release 0.40, plan 47 §7.1, question 424): a document of the kind attestation, the type
// role and the target role:<role>. When it is required, a new role of a user is pending until the user attests the
// current version (with a step-up), and after a new version and its grace period a role of a holder without the
// attestation lapses at the CONSENT_STEP. A pending or lapsed role is in role_states: it stays in user_roles (the
// four-eyes count, the invariant of the owners), and acting_roles leaves it out (the roles that act: require, the
// approvers, the session on the server nodes). The last owner that acts never lapses.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// featureRoleAttestation (plan 47 §11): the documents of the kind attestation of the type role, role_states, and
// the roles that act. A node of an older release counts the roles of user_roles.
const featureRoleAttestation = "check/role-attestation"

// roleDoc is the live attestation of a role.
type roleDoc struct {
	id, role, title string
	version         uint32
	hash            []byte
	required        bool
	graceMs         int64
	published       int64
}

// liveRoleDocs returns the live attestations of the roles of the network, by the role.
func liveRoleDocs(ctx context.Context, q querier, networkID string) (map[string]*roleDoc, error) {
	// S-218: the grace period counts from the later of the publication and the time of the requirement.
	rows, err := q.QueryContext(ctx, `SELECT d.id, d.target, v.title, d.version, v.hash, d.required, d.grace_ms,
		max(v.published_ms, d.required_ms)
		FROM documents d JOIN document_versions v ON v.document_id = d.id AND v.version = d.version
		WHERE d.network_id = ? AND d.kind = 'attestation' AND d.type = 'role' AND d.retired_ms IS NULL`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*roleDoc{}
	for rows.Next() {
		d := &roleDoc{}
		var target string
		if err := rows.Scan(&d.id, &target, &d.title, &d.version, &d.hash, &d.required, &d.graceMs, &d.published); err != nil {
			return nil, err
		}
		d.role = strings.TrimPrefix(target, "role:")
		out[d.role] = d
	}
	return out, rows.Err()
}

// checkRoleDocument checks the parts of PutDocument of the attestation of a role: the gate, the target role:<role>,
// one document for each role, no end of the acceptance and no end of display, and the text of the admin.
func (c *changeSet) checkRoleDocument(ctx context.Context, o *raftv1.PutDocument) error {
	if open, err := gateOpen(ctx, c.apply, featureRoleAttestation); err != nil {
		return err
	} else if !open {
		return reject("PutDocument: the attestation of a role needs release 0.40 on all server nodes")
	}
	role, ok := strings.CutPrefix(o.GetTarget(), "role:")
	if !ok || !slices.Contains(consent.AttestableRoles, role) {
		return reject("PutDocument: the target of an attestation of a role is role:<role> (%s)",
			strings.Join(consent.AttestableRoles, ", "))
	}
	if o.GetAcceptValidMs() != 0 || o.GetDisplayUntilMs() != 0 || o.GetDebugGrant() != nil {
		return reject("PutDocument: an attestation of a role has no end of the acceptance, no end of display and no limits")
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND type = 'role' AND target = ?
		AND retired_ms IS NULL AND id <> ?`, c.net.id, o.GetTarget(), o.GetDocumentId()).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return reject("PutDocument: the network has an attestation of the role %s (change it, or retire it first)", role)
	}
	return nil
}

// attested reports whether the user accepted the version with the hash of the document (the last record).
func attested(ctx context.Context, q querier, docID, userID string, hash []byte) (bool, error) {
	var action string
	var h []byte
	err := q.QueryRowContext(ctx, `SELECT r.action, v.hash FROM consent_records r JOIN document_versions v
		ON v.document_id = r.document_id AND v.version = r.version WHERE r.document_id = ? AND r.user_id = ?
		ORDER BY r.time_ms DESC, r.id DESC LIMIT 1`, docID, userID).Scan(&action, &h)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && action == "accept" && string(h) == string(hash), err
}

// pendingRoles puts each new role of the user (in roles, not in old) into the state pending when its attestation is
// required and the user did not attest its current version; a removed role leaves role_states.
func (c *changeSet) pendingRoles(ctx context.Context, userID string, old, roles []string) error {
	for _, r := range old {
		if !slices.Contains(roles, r) {
			if err := c.exec(ctx, `DELETE FROM role_states WHERE user_id = ? AND role = ?`, userID, r); err != nil {
				return err
			}
		}
	}
	if open, err := gateOpen(ctx, c.apply, featureRoleAttestation); err != nil || !open {
		return err
	}
	docs, err := liveRoleDocs(ctx, c.tx, c.net.id)
	if err != nil {
		return err
	}
	for _, r := range roles {
		d := docs[r]
		if slices.Contains(old, r) || d == nil || !d.required {
			continue
		}
		if ok, err := attested(ctx, c.tx, d.id, userID, d.hash); err != nil || ok {
			return err
		}
		if err := c.exec(ctx, `INSERT INTO role_states (user_id, role, state, since_ms) VALUES (?, ?, 'pending', ?)
			ON CONFLICT (user_id, role) DO NOTHING`, userID, r, c.now); err != nil {
			return err
		}
		c.extraWarnings = append(c.extraWarnings, "the role "+r+" of the user is pending until the user attests it")
	}
	return nil
}

// lastActingOwner reports whether the user is the only active owner whose role acts.
func lastActingOwner(ctx context.Context, q querier, networkID, userID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(DISTINCT u.id) FROM users u JOIN acting_roles r ON r.user_id = u.id
		WHERE u.network_id = ? AND u.state = 'active' AND r.role = 'owner' AND u.id <> ?`, networkID, userID).Scan(&n)
	return n == 0, err
}

// lapseRoles lapses at the step now each role of a holder without the attestation of the current version of a
// required document after its grace period (plan 47 §7.1), except the last owner that acts. It returns the logins of
// the new lapses (the webhook event role.lapsed).
func lapseRoles(ctx context.Context, a *apply, networkID string, now int64) ([]WebhookObject, error) {
	if open, err := gateOpen(ctx, a, featureRoleAttestation); err != nil || !open {
		return nil, err
	}
	tx := a.tx
	docs, err := liveRoleDocs(ctx, tx, networkID)
	if err != nil {
		return nil, err
	}
	var lapsed []WebhookObject
	for _, role := range consent.AttestableRoles {
		d := docs[role]
		if d == nil || !d.required || now < d.published+d.graceMs {
			continue
		}
		// Each holder that is not disabled: an invited user gets the role with its first credentials.
		users, err := column(ctx, tx, `SELECT u.id FROM users u JOIN acting_roles r ON r.user_id = u.id WHERE u.network_id = ?
			AND u.state <> 'disabled' AND u.deleted_ms IS NULL AND r.role = ? ORDER BY u.id`, networkID, role)
		if err != nil {
			return nil, err
		}
		for _, u := range users {
			if ok, err := attested(ctx, tx, d.id, u, d.hash); err != nil {
				return nil, err
			} else if ok {
				continue
			}
			if role == "owner" {
				if last, err := lastActingOwner(ctx, tx, networkID, u); err != nil {
					return nil, err
				} else if last {
					continue // the last owner that acts gets the notices only
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO role_states (user_id, role, state, since_ms) VALUES (?, ?, 'lapsed', ?)
				ON CONFLICT (user_id, role) DO NOTHING`, u, role, now); err != nil {
				return nil, err
			}
			var login string
			_ = tx.QueryRowContext(ctx, `SELECT login FROM users WHERE id = ?`, u).Scan(&login)
			if len(lapsed) < maxWebhookObjects {
				lapsed = append(lapsed, WebhookObject{Type: "user", ID: u, Name: login + " (" + role + ")", Verified: true})
			}
		}
	}
	return lapsed, nil
}

// roleRecorded follows RECORD_CONSENT of an attestation of a role: an acceptance of the current version ends the
// state pending or lapsed of the role (not a lapse of an access review); a withdrawal of a required one lapses the
// role at once (except the last owner that acts).
func roleRecorded(ctx context.Context, tx *sql.Tx, networkID, docID, userID, action string, now int64) error {
	var target string
	var required bool
	if err := tx.QueryRowContext(ctx, `SELECT target, required FROM documents WHERE id = ?`, docID).Scan(&target, &required); err != nil {
		return err
	}
	role := strings.TrimPrefix(target, "role:")
	if action == "accept" {
		_, err := tx.ExecContext(ctx, `DELETE FROM role_states WHERE user_id = ? AND role = ? AND state IN ('pending', 'lapsed')`,
			userID, role)
		return err
	}
	if !required {
		return nil
	}
	if role == "owner" {
		if last, err := lastActingOwner(ctx, tx, networkID, userID); err != nil || last {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO role_states (user_id, role, state, since_ms) SELECT ?, ?, 'lapsed', ?
		WHERE EXISTS (SELECT 1 FROM user_roles WHERE user_id = ? AND role = ?) ON CONFLICT (user_id, role) DO NOTHING`,
		userID, role, now, userID, role)
	return err
}

// roleWaiting returns the attestations of the roles that the user holds (the frontends show them; no gate: a missing
// attestation lets the role lapse, plan 47 §7.1).
func roleWaiting(ctx context.Context, q querier, networkID, userID string, all bool) ([]waitingDoc, error) {
	docs, err := liveRoleDocs(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	var out []waitingDoc
	for _, role := range consent.AttestableRoles {
		d := docs[role]
		if d == nil {
			continue
		}
		var held int
		if err := q.QueryRowContext(ctx, `SELECT count(*) FROM user_roles WHERE user_id = ? AND role = ?`, userID, role).
			Scan(&held); err != nil {
			return nil, err
		}
		if held == 0 {
			continue
		}
		ok, err := attested(ctx, q, d.id, userID, d.hash)
		if err != nil {
			return nil, err
		}
		if ok && !all {
			continue
		}
		w := waitingDoc{id: d.id, typ: consent.TypeRole, title: d.title, hash: d.hash}
		if d.required {
			w.deadline = d.published + d.graceMs // shown; it does not restrict the device
		}
		out = append(out, w)
	}
	return out, nil
}

// clearRoleStates removes the states pending and lapsed of the role of the document (the attestation is no longer
// required, or retired); for the access review, the states review.
func clearRoleStates(ctx context.Context, c *changeSet, docID string) error {
	var target, typ string
	if err := c.tx.QueryRowContext(ctx, `SELECT target, type FROM documents WHERE id = ?`, docID).Scan(&target, &typ); err != nil {
		return err
	}
	if typ == consent.TypeAccessReview { // S-221: the lapses of the review end with the review
		return c.exec(ctx, `DELETE FROM role_states WHERE state = 'review' AND user_id IN (SELECT id FROM users
			WHERE network_id = ?)`, c.net.id)
	}
	if typ != consent.TypeRole {
		return nil
	}
	return c.exec(ctx, `DELETE FROM role_states WHERE role = ? AND state IN ('pending', 'lapsed')
		AND user_id IN (SELECT id FROM users WHERE network_id = ?)`, strings.TrimPrefix(target, "role:"), c.net.id)
}

// featureBreakGlassReason (plan 47 §7.3): the attestation break-glass and its check in a root approval.
const featureBreakGlassReason = "check/break-glass-reason"

// featureApprovalAttestation (plan 47 §7.5): the attestation device-approval and its check in ApproveDevice.
const featureApprovalAttestation = "check/approval-attestation"

// networkAttestations are the attestations with one document for the network, and their gates (§7.3, §7.5).
var networkAttestations = map[string]string{consent.TypeBreakGlass: featureBreakGlassReason,
	consent.TypeDeviceApproval: featureApprovalAttestation, consent.TypeBackupKey: featureBackupKey}

// checkNetworkAttestation checks the parts of PutDocument of the attestation break-glass or device-approval: the gate,
// the target network, one document, no end.
func (c *changeSet) checkNetworkAttestation(ctx context.Context, o *raftv1.PutDocument) error {
	t := o.GetType()
	if open, err := gateOpen(ctx, c.apply, networkAttestations[t]); err != nil {
		return err
	} else if !open {
		return reject("PutDocument: the attestation %s needs release 0.40 on all server nodes", t)
	}
	valid := o.GetAcceptValidMs()
	if t == consent.TypeBackupKey { // plan 47 §7.4: -valid is the period (30 to 365 days)
		if valid != 0 && (valid < MinReviewPeriod.Milliseconds() || valid > MaxReviewPeriod.Milliseconds()) {
			return reject("PutDocument: the period of the attestation backup-key is 30 to 365 days")
		}
		valid = 0
	}
	if o.GetTarget() != "network" || valid != 0 || o.GetDisplayUntilMs() != 0 || o.GetDebugGrant() != nil {
		return reject("PutDocument: the attestation %s has the target network, no end and no limits", t)
	}
	var n int
	if err := c.tx.QueryRowContext(ctx, `SELECT count(*) FROM documents WHERE network_id = ? AND type = ? AND retired_ms IS NULL
		AND id <> ?`, c.net.id, t, o.GetDocumentId()).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return reject("PutDocument: the network has an attestation %s (change it, or retire it first)", t)
	}
	return nil
}

// requiredAttestation returns the hash of the current version of the required attestation of the type (nil: none).
func requiredAttestation(ctx context.Context, a *apply, networkID, typ string) ([]byte, error) {
	if open, err := gateOpen(ctx, a, networkAttestations[typ]); err != nil || !open {
		return nil, err
	}
	var hash []byte
	var required bool
	err := a.tx.QueryRowContext(ctx, `SELECT v.hash, d.required FROM documents d JOIN document_versions v
		ON v.document_id = d.id AND v.version = d.version WHERE d.network_id = ? AND d.type = ? AND d.retired_ms IS NULL
		ORDER BY d.id LIMIT 1`, networkID, typ).Scan(&hash, &required)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !required) {
		return nil, nil
	}
	return hash, err
}

// checkApprovalCode checks ApproveDevice of a pending or quarantined device (plan 47 §7.5): with a required
// attestation device-approval, the hash of its current version and the verification code of the device.
func (c *changeSet) checkApprovalCode(ctx context.Context, o *raftv1.ApproveDevice) error {
	hash, err := requiredAttestation(ctx, c.apply, c.net.id, consent.TypeDeviceApproval)
	if err != nil || hash == nil {
		return err
	}
	var nebula, signing []byte
	if err := c.tx.QueryRowContext(ctx, `SELECT nebula_pubkey, signing_pubkey FROM devices WHERE id = ?`, o.GetDeviceId()).
		Scan(&nebula, &signing); err != nil {
		return err
	}
	long, err := gateOpen(ctx, c.apply, FeatureFixes024)
	if err != nil {
		return err
	}
	if string(o.GetAttestationHash()) != string(hash) {
		return reject("ApproveDevice: the network requires the attestation of the approval: compare the verification " +
			"code with the person and type it (magrathea admin device approve -code <code>)")
	}
	if o.GetVerificationCode() != statemodel.VerificationCode(nebula, signing, long) {
		return reject("ApproveDevice: the verification code is not the code of device %s", o.GetDeviceId())
	}
	return nil
}

// checkBreakGlassReason checks the reason of a root approval (plan 47 §7.3): when the network requires the attestation
// break-glass, the root approval has the hash of its current version and a reason of 1 to 500 characters in one line.
// A reason without a required attestation is checked too (it goes into the audit log).
func checkBreakGlassReason(ctx context.Context, a *apply, networkID string, body *raftv1.Approval) error {
	if r := body.GetBreakGlassReason(); r != "" {
		if err := CheckDocumentText("break-glass: the reason", r, consent.MaxBreakGlassReason, false); err != nil {
			return err
		}
	}
	hash, err := requiredAttestation(ctx, a, networkID, consent.TypeBreakGlass)
	if err != nil || hash == nil {
		return err
	}
	if body.GetBreakGlassReason() == "" || string(body.GetBreakGlassHash()) != string(hash) {
		return reject("break-glass: the network requires the reason of the owner and the current version of the " +
			"attestation break-glass (magrathea change approve -root-key <file> -reason <text>)")
	}
	return nil
}
