package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// WorkloadKeys are the values of the protection of the keys of an instance (plan 73 §4). A class token enrolls only
// an instance with a key directory: a token with many uses is a long-lived secret (memory needs a ServiceAccount).
var workloadTokenKeys = map[string]bool{"file": true, "encrypted": true}

// applyEnrollWorkload enrolls an instance of a workload class with a class token (ENROLL_WORKLOAD, plan 73 §3, §13).
// The node checked the signatures and the rate limits before; the state machine checks them again against the state
// at this index: the body (the network, the time, the keys), the token (not revoked, not expired, uses left, the
// proof), the class (active, the maximum) and the instance name (new, or the slot of the token). A new instance gets
// a new device of the profile of the class; the slot of the token gets new keys in its device (the old certificates
// are blocked by the key epoch).
func applyEnrollWorkload(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.EnrollWorkload{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed EnrollWorkload")
	}
	now := p.GetTimeMs()
	if now <= 0 {
		return reject("ENROLL_WORKLOAD: time_ms not set")
	}
	if err := a.fresh(now); err != nil {
		return err
	}
	b, err := workloadBody(ctx, a, p)
	if err != nil {
		return err
	}
	// The token: known, not revoked, not expired, uses left, and the proof of its value.
	var tokID, classID, fixed string
	var proofKey []byte
	var maxUses, uses, expires int64
	var revoked sql.NullInt64
	err = a.tx.QueryRowContext(ctx, `SELECT t.id, t.class_id, t.instance, t.proof_pubkey, t.max_uses, t.uses,
		t.expires_ms, t.revoked_ms FROM workload_tokens t JOIN workload_classes w ON w.id = t.class_id
		WHERE w.network_id = ? AND t.hash = ?`, net.id, b.GetTokenHash()).
		Scan(&tokID, &classID, &fixed, &proofKey, &maxUses, &uses, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("ENROLL_WORKLOAD: unknown class token")
	}
	if err != nil {
		return err
	}
	switch {
	case revoked.Valid:
		return reject("ENROLL_WORKLOAD: token %s is revoked", tokID)
	case expires <= now:
		return reject("ENROLL_WORKLOAD: token %s is expired", tokID)
	case uses >= maxUses:
		return reject("ENROLL_WORKLOAD: token %s has no uses left", tokID)
	}
	if err := sign.VerifyAll(sign.PurposeWorkloadToken, &signv1.Signed{Body: p.GetBody().GetBody(),
		Signatures: p.GetTokenProof()}, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: proofKey}); err != nil {
		return reject("ENROLL_WORKLOAD: token proof: %v", err)
	}
	w, err := loadWorkloadClass(ctx, a.tx, net.id, classID)
	if err != nil {
		return err
	}
	switch {
	case w.name != b.GetClass():
		return reject("ENROLL_WORKLOAD: the token is for the class %s, not %s", w.name, b.GetClass())
	case w.state != workloadStateActive:
		return reject("ENROLL_WORKLOAD: the class %s is suspended", w.name)
	}
	// The instance name: the fixed name of the token, else the name of the body, else the name of the node.
	inst := p.GetInstance()
	switch {
	case !validName(inst):
		return reject("ENROLL_WORKLOAD: the instance name %q is not a DNS label", inst)
	case fixed != "" && inst != fixed, fixed == "" && b.GetInstance() != "" && inst != b.GetInstance():
		return reject("ENROLL_WORKLOAD: the instance name %q is not the name of the token or of the body", inst)
	}
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE nebula_pubkey = ? OR signing_pubkey = ?`,
		b.GetNebulaPubkey(), b.GetSigningPubkey()).Scan(&uses); err != nil {
		return err
	}
	if uses != 0 {
		return reject("ENROLL_WORKLOAD: a key of the instance is in use")
	}
	var slot string
	switch err := a.tx.QueryRowContext(ctx, `SELECT device_id FROM workload_instances WHERE class_id = ? AND name = ?`,
		classID, inst).Scan(&slot); {
	case errors.Is(err, sql.ErrNoRows):
		err = newWorkloadInstance(ctx, a, net, p, b, w, inst, tokID)
		if err != nil {
			return err
		}
	case err != nil:
		return err
	case fixed == "":
		return reject("ENROLL_WORKLOAD: the class %s has an instance %s", w.name, inst)
	default:
		if err := workloadSlot(ctx, a, slot, b, tokID, now); err != nil {
			return err
		}
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE workload_tokens SET uses = uses + 1 WHERE id = ?`, tokID)
	return err
}

// workloadBody checks the signed WorkloadEnrollBody of an EnrollWorkload: the signature of the instance key, the
// version, the network, the time and the keys.
func workloadBody(ctx context.Context, a *apply, p *raftv1.EnrollWorkload) (*apiv1.WorkloadEnrollBody, error) {
	b := &apiv1.WorkloadEnrollBody{}
	if err := proto.Unmarshal(p.GetBody().GetBody(), b); err != nil {
		return nil, reject("ENROLL_WORKLOAD: malformed body")
	}
	if err := checkLen("nebula_pubkey", b.GetNebulaPubkey(), 32); err != nil {
		return nil, err
	}
	if err := checkDeviceKey(ctx, a, b.GetSigningPubkey()); err != nil {
		return nil, err
	}
	if err := sign.VerifyAll(sign.PurposeWorkloadEnroll, p.GetBody(), sign.DeviceKey(b.GetSigningPubkey())); err != nil {
		return nil, reject("ENROLL_WORKLOAD: the signature of the instance key: %v", err)
	}
	var fingerprint []byte
	if err := a.tx.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&fingerprint); err != nil {
		return nil, err
	}
	switch {
	case b.GetVersion() != 1:
		return nil, reject("ENROLL_WORKLOAD: body version %d", b.GetVersion())
	case !bytes.Equal(b.GetNetworkFingerprint(), fingerprint):
		return nil, reject("ENROLL_WORKLOAD: the body is for another network")
	case len(b.GetTokenHash()) != 32:
		return nil, reject("ENROLL_WORKLOAD: token hash")
	case abs(b.GetTimeMs()-p.GetTimeMs()) > maxClockSkewMs:
		return nil, reject("ENROLL_WORKLOAD: the time of the body is outside the permitted clock difference")
	case !workloadTokenKeys[b.GetKeys()]:
		return nil, reject("ENROLL_WORKLOAD: the keys %q: a class token needs a key directory (file or encrypted)",
			b.GetKeys())
	}
	return b, nil
}

// newWorkloadInstance makes the device and the row of a new instance: active, without an owner user, with the
// profile of the class, the name <instance>.<class> and the address of the command.
func newWorkloadInstance(ctx context.Context, a *apply, net *network, p *raftv1.EnrollWorkload,
	b *apiv1.WorkloadEnrollBody, w *workloadClassRow, inst, tokID string) error {
	var n, max uint32
	if err := a.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM workload_instances WHERE class_id = ?1),
		max_instances FROM workload_classes WHERE id = ?1`, w.id).Scan(&n, &max); err != nil {
		return err
	}
	if n >= max {
		return reject("ENROLL_WORKLOAD: the class %s has its maximum of %d instances", w.name, max)
	}
	if !ids.Valid(ids.Device, p.GetDeviceId()) {
		return reject("ENROLL_WORKLOAD: device ID %q", p.GetDeviceId())
	}
	name := inst + "." + w.name
	var other int
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE id = ?1 OR (network_id = ?2 AND name = ?3
		AND state <> 'revoked')`, p.GetDeviceId(), net.id, name).Scan(&other); err != nil {
		return err
	}
	if other != 0 {
		return reject("ENROLL_WORKLOAD: the device ID or the name %s is in use", name)
	}
	p4, err := parseCIDR4(net.cidr4)
	if err != nil {
		return err
	}
	p6, err := parseCIDR6(net.cidr6)
	if err != nil {
		return err
	}
	host, ip4, ip6, err := hostNumber(p4, p6, p.GetIp4(), p.GetIp6())
	if err != nil {
		return err
	}
	// Not an address of an IP pool lease, and not the fixed address of a join token.
	if err := a.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM ip_leases WHERE network_id = ?1 AND host_number = ?2)
		+ (SELECT count(*) FROM tokens WHERE network_id = ?1 AND host_number = ?2`+validToken+`)`, net.id, host,
		p.GetTimeMs()).Scan(&other); err != nil {
		return err
	}
	if other != 0 {
		return reject("ENROLL_WORKLOAD: host number %d is in a lease or reserved by a token", host)
	}
	now := p.GetTimeMs()
	keyID := sign.DeviceKey(b.GetSigningPubkey()).ID()
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO devices (id, network_id, name, owner_user_id, owner_profile_id,
		state, nebula_pubkey, signing_pubkey, signing_key_id, key_epoch, host_number, ip4, ip6, created_ms,
		suspended_with_owner, restricted_until_ms, state_since_ms) VALUES (?, ?, ?, NULL, ?, 'active', ?, ?, ?, 0, ?, ?, ?,
		?, 0, NULL, ?)`, p.GetDeviceId(), net.id, name, w.profile, b.GetNebulaPubkey(), b.GetSigningPubkey(), keyID[:],
		host, ip4.String(), ip6.String(), now, now); err != nil {
		return err
	}
	if err := allocateDeviceHost(ctx, a, net.id, host, p.GetDeviceId(), now, false); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `INSERT INTO workload_instances (device_id, class_id, name, keys, token_id,
		enrolled_ms) VALUES (?, ?, ?, ?, ?, ?)`, p.GetDeviceId(), w.id, inst, b.GetKeys(), tokID, now)
	return err
}

// workloadSlot gives the device of the slot of a token its new keys (DR-1): the same name and address; the key
// epoch blocks the old certificates.
func workloadSlot(ctx context.Context, a *apply, device string, b *apiv1.WorkloadEnrollBody, tokID string,
	now int64) error {
	var state string
	if err := a.tx.QueryRowContext(ctx, `SELECT state FROM devices WHERE id = ?`, device).Scan(&state); err != nil {
		return err
	}
	if state != "active" {
		return reject("ENROLL_WORKLOAD: the device of the slot is %s", state)
	}
	keyID := sign.DeviceKey(b.GetSigningPubkey()).ID()
	if _, err := a.tx.ExecContext(ctx, `UPDATE devices SET nebula_pubkey = ?, signing_pubkey = ?, signing_key_id = ?,
		key_epoch = key_epoch + 1 WHERE id = ?`, b.GetNebulaPubkey(), b.GetSigningPubkey(), keyID[:], device); err != nil {
		return err
	}
	_, err := a.tx.ExecContext(ctx, `UPDATE workload_instances SET keys = ?, token_id = ?, enrolled_ms = ?
		WHERE device_id = ?`, b.GetKeys(), tokID, now, device)
	return err
}
