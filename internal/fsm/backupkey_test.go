package fsm

import (
	"crypto/sha256"
	"testing"

	"filippo.io/age"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestBackupKey (plan 47 §7.4): the holder of a recipient (only owners, a recipient of the backups), the challenge of
// a node, the attestation of the holder with the code (not another user, not a wrong code, not after 7 days), and the
// due attestation after the period of the required document.
func TestBackupKey(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	key, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	r := key.Recipient().String()
	bob := n.addUser("bob")
	carol := n.addUser("carol")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetBackupRecipients{Recipients: []string{r}}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetBackupKeyHolder{Recipient: "age1other", UserId: bob.user}), nil)),
		"not a recipient")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetBackupKeyHolder{Recipient: r, UserId: bob.user}), nil)))
	docID := newID(t, ids.Document, n.f.now)
	day := int64(86400_000)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: docID, Type: consent.TypeBackupKey,
		Title: "Backup keys", Text: "I keep the key of the backups offline.", Target: "network", Required: true,
		AcceptValidMs: 30 * day}), nil)))
	due, err := BackupKeysToChallenge(ctx, n.db, n.netID(), n.now)
	if err != nil || len(due) != 1 || due[0] != r {
		t.Fatalf("the recipients to challenge: %v %v", due, err)
	}
	h := sha256.Sum256([]byte("ABCD2345"))
	challenge := func(recipient string) []byte {
		return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_BACKUP_KEY_CHALLENGE,
			&raftv1.BackupKeyChallenge{Recipient: recipient, Ciphertext: []byte("armored"), CodeHash: h[:]})
	}
	mustApply(t, n.apply(challenge(r)))
	if due, _ := BackupKeysToChallenge(ctx, n.db, n.netID(), n.now); len(due) != 0 {
		t.Fatalf("a second challenge in 7 days: %v", due)
	}
	attest := func(p party, code string) []byte {
		return n.changeSet(p, ops(&raftv1.AttestBackupKey{Recipient: r, Code: code}), nil)
	}
	wantReject(t, n.apply(attest(carol, "ABCD2345")), "not the holder")
	wantReject(t, n.apply(attest(bob, "WRONG000")), "the code is wrong")
	mustApply(t, n.apply(attest(bob, "ABCD2345")))
	keys, err := BackupKeys(ctx, n.db, n.netID(), n.now)
	if err != nil || len(keys) != 1 || keys[0].GetAttestedMs() == 0 || keys[0].GetDue() || keys[0].GetHolder() != "bob" {
		t.Fatalf("after the attestation: %v %v", keys, err)
	}
	// After the period: due again; a challenge older than 7 days is refused.
	if keys, _ := BackupKeys(ctx, n.db, n.netID(), n.now+31*day); !keys[0].GetDue() {
		t.Fatal("not due after the period")
	}
	mustApply(t, n.apply(challenge(r)))
	n.now += 8 * day
	wantReject(t, n.apply(attest(bob, "ABCD2345")), "no code of the last 7 days")
}
