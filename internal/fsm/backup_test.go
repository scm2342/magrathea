package fsm

import (
	"testing"

	"filippo.io/age"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestBackupRecipients (ADR-0046): the age recipients of the backups; an owner sets them, critical; only X25519
// recipients, 1 to 8.
func TestBackupRecipients(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	id, _ := age.GenerateX25519Identity()
	ok := &raftv1.SetBackupRecipients{Recipients: []string{id.Recipient().String()}}
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetBackupRecipients{
		SetBackupRecipients: ok}}}); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetBackupRecipients{Recipients: []string{"ssh-ed25519 AAAA"}}), nil)),
		"recipient")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetBackupRecipients{}), nil)), "recipient")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(ok), nil)))
	var got string
	if err := n.db.QueryRow(`SELECT backup_recipients FROM networks`).Scan(&got); err != nil || got != id.Recipient().String() {
		t.Fatalf("recipients %q %v", got, err)
	}
	admin := n.addUser("bob", "admin")
	wantReject(t, n.apply(n.changeSet(admin, ops(ok), nil)), "role")
}
