package admin

import (
	"context"
	"strings"
	"testing"

	"filippo.io/age"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/backup"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/servernode"
)

// TestBackup (ADR-0046): an owner sets the recipients and gets a backup; only the identity decrypts it, and it
// passes the checks of a restore (the checkpoint, the manifest chain, the attestation of the voter).
func TestBackup(t *testing.T) {
	first := ownerNodeOpts(t, nil, func(o *servernode.RunOptions) { o.CheckpointEvery = 8 })
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	if _, err := alice.Backup(ctx); err == nil {
		t.Fatal("a backup without recipients")
	}
	id, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	if _, err := alice.SetBackupRecipients(ctx, []string{id.Recipient().String()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ { // past a checkpoint
		gid, _ := alice.NewID(ids.Group)
		if _, err := alice.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "g" + string(rune('a'+i))})); err != nil {
			t.Fatal(err)
		}
	}
	r, err := alice.Backup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := age.GenerateX25519Identity() //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	if _, err := backup.Decrypt(r.GetBackup(), other); err == nil {
		t.Error("decrypted with another identity")
	}
	b, err := backup.Decrypt(r.GetBackup(), id)
	if err != nil {
		t.Fatal(err)
	}
	if b.GetCheckpointIndex() == 0 || b.GetLastIndex() < b.GetCheckpointIndex() {
		t.Fatalf("checkpoint %d, last %d", b.GetCheckpointIndex(), b.GetLastIndex())
	}
	if _, err := backup.Verify(ctx, b, t.TempDir()); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// Plan 44 §3.7: the file of format 2; its header passes the check without the age key and has the content.
	h, err := backup.VerifyFile(r.GetBackup(), b.GetNetworkFingerprint())
	if err != nil || h.GetRevision() == 0 || h.GetLastIndex() != b.GetLastIndex() || h.Attested < 1 {
		t.Fatalf("the header: %+v %v", h, err)
	}
	if _, _, err := backup.Open(r.GetBackup(), id); err != nil {
		t.Fatalf("open: %v", err)
	}
	// A changed state hash: refused.
	b.StateHash[0] ^= 1
	if _, err := backup.Verify(ctx, b, t.TempDir()); err == nil {
		t.Error("verified a backup with another state hash")
	}
}

// TestProposedSecondOwner (S-158, SR-2026-12-05b): the text of a proposal under the owner rule names a second owner,
// not "a second owner or admin".
func TestProposedSecondOwner(t *testing.T) {
	for _, c := range []struct {
		second bool
		want   string
	}{{true, "a second owner (magrathea"}, {false, "a second owner or admin"}} {
		e := &ProposedError{ID: "chg_1", SecondOwner: c.second}
		if !strings.Contains(e.Error(), c.want) || e.Needs() == "" {
			t.Errorf("second owner %v: %q", c.second, e.Error())
		}
	}
}
