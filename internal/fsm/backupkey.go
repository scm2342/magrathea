package fsm

// The holders of the backup keys (release 0.40, plan 47 §7.4): an owner names the holder of each age recipient of
// the backups (operation 95); the leader encrypts a random code to the recipient (BACKUP_KEY_CHALLENGE, a node command:
// the code is not deterministic); the holder decrypts it with the key outside Magrathea and enters it (operation 96).
// The attestation backup-key (its -valid is the period, default 180 days) makes a missing proof a warning of the
// backup status. A node knows the code: the control proves the key against a lost key, not against a compromised
// node. No recipient is removed (a removal could lose the backups).

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// featureBackupKey (plan 47 §11): the holders, the challenge and the attestation of the backup keys.
const featureBackupKey = "check/backup-key"

// The times of §7.4.
const (
	DefaultBackupKeyPeriod = 180 * 24 * time.Hour
	BackupKeyCodeValid     = 7 * 24 * time.Hour
)

// setBackupKeyHolder is operation 95: an owner names the holder of a recipient (empty user: none).
func (c *changeSet) setBackupKeyHolder(ctx context.Context, o *raftv1.SetBackupKeyHolder) error {
	if err := c.require([]string{"owner"}, "SetBackupKeyHolder"); err != nil {
		return err
	}
	if open, err := gateOpen(ctx, c.apply, featureBackupKey); err != nil {
		return err
	} else if !open {
		return reject("SetBackupKeyHolder needs release 0.40 on all server nodes")
	}
	rs, err := BackupRecipients(ctx, c.tx)
	if err != nil {
		return err
	}
	if !slices.Contains(rs, o.GetRecipient()) {
		return reject("SetBackupKeyHolder: %q is not a recipient of the backups", o.GetRecipient())
	}
	var holder any
	if o.GetUserId() != "" {
		if err := c.mustExist(ctx, "user", o.GetUserId(), qUser); err != nil {
			return err
		}
		holder = o.GetUserId()
	}
	return c.exec(ctx, `INSERT INTO backup_keys (network_id, recipient, holder_user_id) VALUES (?, ?, ?)
		ON CONFLICT (network_id, recipient) DO UPDATE SET holder_user_id = excluded.holder_user_id, ciphertext = NULL,
		code_hash = NULL, challenge_ms = 0, attested_ms = 0`, c.net.id, o.GetRecipient(), holder)
}

// attestBackupKey is operation 96: the holder enters the code of the last challenge (at most 7 days old).
func (c *changeSet) attestBackupKey(ctx context.Context, o *raftv1.AttestBackupKey) error {
	if open, err := gateOpen(ctx, c.apply, featureBackupKey); err != nil {
		return err
	} else if !open {
		return reject("AttestBackupKey needs release 0.40 on all server nodes")
	}
	var holder sql.NullString
	var hash []byte
	var at int64
	err := c.tx.QueryRowContext(ctx, `SELECT holder_user_id, code_hash, challenge_ms FROM backup_keys WHERE network_id = ?
		AND recipient = ?`, c.net.id, o.GetRecipient()).Scan(&holder, &hash, &at)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (!holder.Valid || holder.String != c.author)) {
		return reject("AttestBackupKey: you are not the holder of the recipient %q", o.GetRecipient())
	}
	if err != nil {
		return err
	}
	if len(hash) == 0 || c.now > at+BackupKeyCodeValid.Milliseconds() {
		return reject("AttestBackupKey: no code of the last 7 days for the recipient; the leader makes a new one in the next hour")
	}
	got := sha256.Sum256([]byte(o.GetCode()))
	if subtle.ConstantTimeCompare(got[:], hash) != 1 {
		return reject("AttestBackupKey: the code is wrong (decrypt the challenge with the key of the recipient: age -d)")
	}
	return c.exec(ctx, `UPDATE backup_keys SET attested_ms = ?, ciphertext = NULL, code_hash = NULL WHERE network_id = ?
		AND recipient = ?`, c.now, c.net.id, o.GetRecipient())
}

// applyBackupKeyChallenge is the node command BACKUP_KEY_CHALLENGE: the challenge of a recipient with a holder.
func applyBackupKeyChallenge(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	if open, err := gateOpen(ctx, a, featureBackupKey); err != nil {
		return err
	} else if !open {
		return reject("BACKUP_KEY_CHALLENGE needs release 0.40 on all server nodes")
	}
	p := &raftv1.BackupKeyChallenge{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil || len(p.GetCodeHash()) != 32 || len(p.GetCiphertext()) == 0 ||
		len(p.GetCiphertext()) > 4096 {
		return reject("malformed BackupKeyChallenge")
	}
	now := max(a.env.GetSubmittedMs(), a.hwm)
	res, err := a.tx.ExecContext(ctx, `UPDATE backup_keys SET ciphertext = ?, code_hash = ?, challenge_ms = ? WHERE network_id = ?
		AND recipient = ? AND holder_user_id IS NOT NULL`, p.GetCiphertext(), p.GetCodeHash(), now, net.id, p.GetRecipient())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return reject("BACKUP_KEY_CHALLENGE: the recipient has no holder")
	}
	return nil
}

// backupKeyPeriod returns the period of the required attestation backup-key (0: not required).
func backupKeyPeriod(ctx context.Context, q querier, networkID string) (int64, error) {
	var valid int64
	var required bool
	err := q.QueryRowContext(ctx, `SELECT accept_valid_ms, required FROM documents WHERE network_id = ? AND type = ?
		AND retired_ms IS NULL ORDER BY id LIMIT 1`, networkID, consent.TypeBackupKey).Scan(&valid, &required)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !required) {
		return 0, nil
	}
	if valid <= 0 {
		valid = DefaultBackupKeyPeriod.Milliseconds()
	}
	return valid, err
}

// BackupKeys returns the holders of the recipients and their attestations at now; due: the attestation is older than
// the period of the required attestation backup-key.
func BackupKeys(ctx context.Context, q querier, networkID string, now int64) ([]*apiv1.BackupKeyState, error) {
	period, err := backupKeyPeriod(ctx, q, networkID)
	if err != nil {
		return nil, err
	}
	rs, err := BackupRecipients(ctx, q)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT k.recipient, coalesce(u.login, ''), k.attested_ms, k.ciphertext, k.challenge_ms
		FROM backup_keys k LEFT JOIN users u ON u.id = k.holder_user_id WHERE k.network_id = ? ORDER BY k.recipient`, networkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*apiv1.BackupKeyState
	for rows.Next() {
		k := &apiv1.BackupKeyState{}
		if err := rows.Scan(&k.Recipient, &k.Holder, &k.AttestedMs, &k.Challenge, &k.ChallengeMs); err != nil {
			return nil, err
		}
		if !slices.Contains(rs, k.GetRecipient()) {
			continue // a recipient that is no longer one
		}
		k.Due = period > 0 && k.Holder != "" && k.AttestedMs+period <= now
		out = append(out, k)
	}
	return out, rows.Err()
}

// BackupKeysToChallenge returns the recipients with a holder that need a new challenge at now: the attestation is due
// and no challenge of the last 7 days waits.
func BackupKeysToChallenge(ctx context.Context, q querier, networkID string, now int64) ([]string, error) {
	keys, err := BackupKeys(ctx, q, networkID, now)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, k := range keys {
		if k.GetDue() && (len(k.GetChallenge()) == 0 || k.GetChallengeMs()+BackupKeyCodeValid.Milliseconds() <= now) {
			out = append(out, k.GetRecipient())
		}
	}
	return out, nil
}
