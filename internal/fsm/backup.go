package fsm

import (
	"context"
	"strings"

	"filippo.io/age"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/agekey"
)

// maxBackupRecipients is the largest number of the age recipients of the backups.
const maxBackupRecipients = 8

// setBackupRecipients sets the age recipients of the encrypted backups (operation 47, ADR-0046): an owner, risk
// critical (a holder of a recipient key can read the state); 1 to 8. With the gate check/pq-backup only post-quantum
// recipients (age1pq1…, question 457): an encrypted backup at a remote target is the case "store now, decrypt later";
// without the gate only X25519 recipients, as a node of an older release.
func (c *changeSet) setBackupRecipients(ctx context.Context, o *raftv1.SetBackupRecipients) error {
	if err := c.require(rolesRBAC, "SetBackupRecipients"); err != nil {
		return err
	}
	rs := o.GetRecipients()
	if len(rs) == 0 || len(rs) > maxBackupRecipients {
		return reject("SetBackupRecipients: 1 to %d recipients", maxBackupRecipients)
	}
	pq, err := gateOpen(ctx, c.apply, featurePQBackup)
	if err != nil {
		return err
	}
	for i, r := range rs {
		if pq {
			if _, err := age.ParseHybridRecipient(r); err != nil {
				return reject("SetBackupRecipients: recipient %d (%s) is not a post-quantum age recipient (age1pq1…: "+
					"age-keygen -pq)", i+1, agekey.Short(r))
			}
		} else if _, err := age.ParseX25519Recipient(r); err != nil { //nolint:staticcheck // a node of an older release
			return reject("SetBackupRecipients: recipient %d (%s) is not an age X25519 recipient (age1...); the "+
				"post-quantum recipients (age1pq1…) need the feature %s on all server nodes", i+1, agekey.Short(r),
				featurePQBackup)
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
