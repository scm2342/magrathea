package fsm

import (
	"context"
	"strings"

	"filippo.io/age"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// maxBackupRecipients is the largest number of the age recipients of the backups.
const maxBackupRecipients = 8

// setBackupRecipients sets the age recipients of the encrypted backups (operation 47, ADR-0046): an owner, risk
// critical (a holder of a recipient key can read the state). Only X25519 recipients; 1 to 8.
func (c *changeSet) setBackupRecipients(ctx context.Context, o *raftv1.SetBackupRecipients) error {
	if err := c.require(rolesRBAC, "SetBackupRecipients"); err != nil {
		return err
	}
	rs := o.GetRecipients()
	if len(rs) == 0 || len(rs) > maxBackupRecipients {
		return reject("SetBackupRecipients: 1 to %d recipients", maxBackupRecipients)
	}
	for _, r := range rs {
		if _, err := age.ParseX25519Recipient(r); err != nil { //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
			return reject("SetBackupRecipients: %q is not an age X25519 recipient (age1...)", r)
		}
	}
	before, err := BackupRecipients(ctx, c.tx)
	if err != nil {
		return err
	}
	if err := c.exec(ctx, `UPDATE networks SET backup_recipients = ? WHERE id = ?`, strings.Join(rs, "\n"), c.net.id); err != nil {
		return err
	}
	return c.recipientsWait(ctx, before, rs)
}

// BackupRecipients returns the age recipients of the backups of the network (empty: none).
func BackupRecipients(ctx context.Context, q querier) ([]string, error) {
	var s string
	if err := q.QueryRowContext(ctx, `SELECT backup_recipients FROM networks`).Scan(&s); err != nil {
		return nil, err
	}
	if s == "" {
		return nil, nil
	}
	return strings.Split(s, "\n"), nil
}
