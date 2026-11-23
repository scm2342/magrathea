package fsm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// rotateStates are the device states that can rotate keys. A suspended or revoked device can not (plans/02).
var rotateStates = map[string]bool{"active": true, "pending": true, "quarantined": true}

// applyRotateDeviceKeys replaces the keys of a device (plans/02, plans/16). The old and the new signing key signed
// the rotation (purpose "rotate"); key_epoch is the next epoch, so a rotation can not be applied twice. The device
// keeps its ID, name and addresses. The certificates of older epochs go to the blocklist (internal/server).
func applyRotateDeviceKeys(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	p := &raftv1.RotateDeviceKeys{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RotateDeviceKeys")
	}
	r := &signv1.RotateDeviceKeys{}
	if err := proto.Unmarshal(p.GetRotation().GetBody(), r); err != nil {
		return reject("malformed key rotation")
	}
	switch {
	case a.env.GetSigner() != r.GetDeviceId():
		return reject("envelope signer is not the device")
	case p.GetTimeMs() <= 0:
		return reject("no time")
	case r.GetVersion() != 1:
		return reject("key rotation version %d", r.GetVersion())
	case len(r.GetNewNebulaPubkey()) != 32 || len(r.GetNewSigningPubkey()) != ed25519.PublicKeySize:
		return reject("new keys: need an X25519 Nebula key and an Ed25519 signing key")
	case abs(r.GetTimeMs()-p.GetTimeMs()) > maxClockSkewMs:
		return reject("time of the rotation outside the permitted clock difference")
	}
	var state string
	var oldKey []byte
	var epoch uint64
	err = a.tx.QueryRowContext(ctx, `SELECT state, signing_pubkey, key_epoch FROM devices WHERE id = ? AND network_id = ?`,
		r.GetDeviceId(), net.id).Scan(&state, &oldKey, &epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("unknown device %s", r.GetDeviceId())
	}
	if err != nil {
		return err
	}
	if !rotateStates[state] {
		return reject("device %s is %s", r.GetDeviceId(), state)
	}
	if r.GetKeyEpoch() != epoch+1 {
		return reject("key epoch %d, want %d", r.GetKeyEpoch(), epoch+1)
	}
	if bytes.Equal(oldKey, r.GetNewSigningPubkey()) {
		return reject("the new signing key is the old key")
	}
	newKey := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: r.GetNewSigningPubkey()}
	old := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: oldKey}
	if err := sign.VerifyAll(sign.PurposeRotate, p.GetRotation(), old, newKey); err != nil {
		return reject("signature: %v", err)
	}
	var n int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE nebula_pubkey = ? OR signing_pubkey = ?`,
		r.GetNewNebulaPubkey(), r.GetNewSigningPubkey()).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("a new key is in use")
	}
	id := newKey.ID()
	_, err = a.tx.ExecContext(ctx, `UPDATE devices SET nebula_pubkey = ?, signing_pubkey = ?, signing_key_id = ?, key_epoch = ?
		WHERE id = ?`, r.GetNewNebulaPubkey(), r.GetNewSigningPubkey(), id[:], r.GetKeyEpoch(), r.GetDeviceId())
	return err
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}
