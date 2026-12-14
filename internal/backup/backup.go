// Package backup is the encrypted backup of the replicated state (ADR-0046): the newest checkpoint of ADR-0042 with
// the attestations of the voters and the Raft entries after it, encrypted with age to the recipients of the
// network. Verify checks a backup before a restore.
package backup

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
	"filippo.io/age/armor"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/attest"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"

	_ "modernc.org/sqlite" // the driver of the checkpoint
)

// Encrypt returns the backup encrypted to the age X25519 recipients.
func Encrypt(b *backupv1.Backup, recipients []string) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("backup: the network has no backup recipients (magrathea admin backup recipients)")
	}
	var rs []age.Recipient
	for _, r := range recipients {
		x, err := age.ParseX25519Recipient(r) //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
		if err != nil {
			return nil, err
		}
		rs = append(rs, x)
	}
	plain, err := proto.Marshal(b)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, rs...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Decrypt returns the backup of an encrypted file of format 1 or 2; it does not check the header of format 2 (Open
// does).
func Decrypt(file []byte, identities ...age.Identity) (*backupv1.Backup, error) {
	_, data, err := Split(file)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(data), identities...)
	if err != nil {
		return nil, fmt.Errorf("backup: decrypt: %w", err)
	}
	plain, err := io.ReadAll(io.LimitReader(r, 1<<31))
	if err != nil {
		return nil, err
	}
	b := &backupv1.Backup{}
	if err := proto.Unmarshal(plain, b); err != nil {
		return nil, err
	}
	if b.GetVersion() != 1 {
		return nil, fmt.Errorf("backup: version %d", b.GetVersion())
	}
	return b, nil
}

var snapshotMagic = []byte("MGSNAP2\n")

// Checkpoint returns the index and the database file of the checkpoint of the snapshot of b.
func Checkpoint(b *backupv1.Backup) (uint64, []byte, error) {
	r := bufio.NewReader(bytes.NewReader(b.GetSnapshot()))
	head := make([]byte, len(snapshotMagic))
	if _, err := io.ReadFull(r, head); err != nil || !bytes.Equal(head, snapshotMagic) {
		return 0, nil, errors.New("backup: not a snapshot of ADR-0042")
	}
	var n [8]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return 0, nil, err
	}
	index := binary.BigEndian.Uint64(n[:])
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint64(n[:])
	if size == 0 || size > uint64(len(b.GetSnapshot())) {
		return 0, nil, errors.New("backup: the snapshot has no checkpoint")
	}
	db := make([]byte, size)
	if _, err := io.ReadFull(r, db); err != nil {
		return 0, nil, err
	}
	return index, db, nil
}

// Chain returns the manifest chain of the state database db; fingerprint is the anchor of version 1.
func Chain(ctx context.Context, db *sql.DB, fingerprint []byte) (*manifest.Chain, error) {
	rows, err := db.QueryContext(ctx, `SELECT signed FROM manifests ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var chain *manifest.Chain
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		s := &signv1.Signed{}
		if err := proto.Unmarshal(raw, s); err != nil {
			return nil, err
		}
		if chain == nil {
			if chain, err = manifest.New(s, fingerprint); err != nil {
				return nil, err
			}
		} else if err := chain.Append(s); err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if chain == nil {
		return nil, errors.New("backup: the state has no manifest")
	}
	return chain, nil
}

// Verify checks a backup (ADR-0046): the checkpoint has the state hash of the backup, its manifest chain starts at
// the network fingerprint, and a majority of the voters of its manifest attested the state hash. It returns the
// manifest chain of the checkpoint.
func Verify(ctx context.Context, b *backupv1.Backup, tmpDir string) (*manifest.Chain, error) {
	index, db, err := Checkpoint(b)
	if err != nil {
		return nil, err
	}
	if index != b.GetCheckpointIndex() {
		return nil, errors.New("backup: the checkpoint is not the one of the backup")
	}
	f, err := os.CreateTemp(tmpDir, "backup-checkpoint-*.db")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.Write(db); err != nil {
		f.Close()
		return nil, err
	}
	f.Close()
	cp, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return nil, err
	}
	defer cp.Close()
	h, err := fsm.StateHash(ctx, cp)
	if err != nil {
		return nil, fmt.Errorf("backup: the state hash of the checkpoint: %w", err)
	}
	if !bytes.Equal(h[:], b.GetStateHash()) {
		return nil, errors.New("backup: the checkpoint does not have the state hash of the backup")
	}
	chain, err := Chain(ctx, cp, b.GetNetworkFingerprint())
	if err != nil {
		return nil, fmt.Errorf("backup: the manifest chain of the checkpoint: %w", err)
	}
	voters, agree := 0, 0
	for _, n := range chain.Current().GetNodes() {
		if n.GetRole() != signv1.ManifestNode_ROLE_VOTER {
			continue
		}
		voters++
		key := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: n.GetApiPubkey()}
		for _, a := range b.GetAttestations() {
			if got, err := attest.Verify(a, b.GetNetworkFingerprint(), n.GetId(), index, key); err == nil && got == h {
				agree++
				break
			}
		}
	}
	if agree < sign.Majority(voters) {
		return nil, fmt.Errorf("backup: %d of %d voters attested the checkpoint, a majority is necessary", agree, voters)
	}
	return chain, nil
}

// EncryptText encrypts a short text to one age X25519 recipient, armored (plan 47 §7.4: the challenge of a backup key;
// the holder decrypts it with age -d).
func EncryptText(text []byte, recipient string) ([]byte, error) {
	r, err := age.ParseX25519Recipient(recipient) //nolint:staticcheck // X25519 until the post-quantum keys (question 457)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	a := armor.NewWriter(&out)
	w, err := age.Encrypt(a, r)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(text); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := a.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
