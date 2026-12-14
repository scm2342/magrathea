package backup

import (
	"context"
	"testing"

	"filippo.io/age"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
)

// TestEncrypt (ADR-0046): only a holder of a recipient key reads the backup; a backup without a valid checkpoint
// is refused.
func TestEncrypt(t *testing.T) {
	id, _ := age.GenerateX25519Identity()    //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	other, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	b := &backupv1.Backup{Version: 1, NodeId: "nod_1", Snapshot: []byte("not a snapshot")}
	if _, err := Encrypt(b, nil); err == nil {
		t.Error("a backup without recipients")
	}
	enc, err := Encrypt(b, []string{id.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(enc, other); err == nil {
		t.Error("decrypted with another key")
	}
	got, err := Decrypt(enc, id)
	if err != nil || got.GetNodeId() != "nod_1" {
		t.Fatalf("decrypt: %v %v", got, err)
	}
	if _, err := Verify(context.Background(), got, t.TempDir()); err == nil {
		t.Error("verified a backup without a checkpoint")
	}
}
