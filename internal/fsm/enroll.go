package fsm

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// deviceStateOf maps the approval mode of a token to the state of a new device (plans/03). auto-restricted
// (Phase 6) needs a new command version: a change of the meaning of a command version would make old and new
// nodes disagree.
var deviceStateOf = map[string]string{"auto": "active", "holding": "quarantined", "approval": "pending"}

// applyEnrollDevice makes a device with a token (plans/15). The node that handled the enrollment signs it. The
// node checked the proof of possession of the signing key and the rate limits before; the FSM checks the token,
// the keys, the name and the address against the state at this index.
func applyEnrollDevice(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.EnrollDevice{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed EnrollDevice")
	}
	now := p.GetTimeMs()
	if err := checkNewDevice(ctx, a, p); err != nil {
		return err
	}
	if err := checkLen("token hash", p.GetTokenHash(), 32); err != nil {
		return err
	}

	// Token: known, not revoked, not expired, uses left.
	var (
		tokID, kind, mode string
		userID, profileID sql.NullString
		maxUses, uses     int64
		expires           int64
		revoked           sql.NullInt64
		proofKey          []byte
		replaces          sql.NullString
	)
	err = a.tx.QueryRowContext(ctx, `SELECT id, kind, user_id, profile_id, approval_mode, max_uses, uses, expires_ms,
		revoked_ms, proof_pubkey, replaces_device_id FROM tokens WHERE network_id = ? AND hash = ?`, net.id, p.GetTokenHash()).
		Scan(&tokID, &kind, &userID, &profileID, &mode, &maxUses, &uses, &expires, &revoked, &proofKey, &replaces)
	if errors.Is(err, sql.ErrNoRows) {
		return reject("unknown token")
	}
	if err != nil {
		return err
	}
	switch {
	case revoked.Valid:
		return reject("token %s is revoked", tokID)
	case expires <= now:
		return reject("token %s is expired", tokID)
	case maxUses != 0 && uses >= maxUses:
		return reject("token %s has no uses left", tokID)
	}
	state, restrictedUntil, err := modeState(ctx, a, net.id, mode, now)
	if err != nil {
		return err
	}
	if err := checkTokenProof(ctx, a, p, proofKey); err != nil {
		return err
	}

	// Owner: a user that is not disabled, or a profile that is not deleted.
	if kind == "user" {
		var userState string
		if err := a.tx.QueryRowContext(ctx, `SELECT state FROM users WHERE id = ?`, userID.String).Scan(&userState); err != nil {
			return err
		}
		if userState == "disabled" {
			return reject("user %s is disabled", userID.String)
		}
	} else {
		var deleted sql.NullInt64
		if err := a.tx.QueryRowContext(ctx, `SELECT deleted_ms FROM profiles WHERE id = ?`, profileID.String).
			Scan(&deleted); err != nil {
			return err
		}
		if deleted.Valid {
			return reject("profile %s is deleted", profileID.String)
		}
	}

	return enrollRows(ctx, a, net, p, tokID, userID, profileID, replaces, state, restrictedUntil)
}

// checkNewDevice checks the time, the ID, the name and the keys of a new device.
func checkNewDevice(ctx context.Context, a *apply, p *raftv1.EnrollDevice) error {
	if p.GetTimeMs() <= 0 {
		return reject("time_ms not set")
	}
	if err := a.fresh(p.GetTimeMs()); err != nil {
		return err
	}
	if !ids.Valid(ids.Device, p.GetDeviceId()) {
		return reject("device ID %q invalid", p.GetDeviceId())
	}
	if !validName(p.GetName()) {
		return reject("device name %q is not a DNS label", p.GetName())
	}
	if err := checkLen("nebula_pubkey", p.GetNebulaPubkey(), 32); err != nil {
		return err
	}
	return checkDeviceKey(ctx, a, p.GetSigningPubkey())
}

// modeState is the state of a new device for the approval mode (plans/03): auto-restricted (release 0.17) is
// active with only the group mg:new-device until the end of the period (restrictedUntil; NULL: not restricted).
func modeState(ctx context.Context, a *apply, networkID, mode string, now int64) (string, any, error) {
	if mode == "auto-restricted" {
		if on, err := gateOpen(ctx, a, featureAutoRestricted); err != nil {
			return "", nil, err
		} else if !on {
			return "", nil, reject("approval mode auto-restricted: not all server nodes have release 0.17")
		}
		l, err := loadLifecycle(ctx, a.tx, networkID)
		if err != nil {
			return "", nil, err
		}
		return "active", now + l.restrictedMs, nil
	}
	state, ok := deviceStateOf[mode]
	if !ok {
		return "", nil, reject("approval mode %q is not supported by EnrollDevice version 1", mode)
	}
	return state, nil, nil
}

// enrollRows checks the name, the keys and the address of a new device and writes it (EnrollDevice and
// EnrollOidcDevice). tokID is the token of the enrollment, or empty (OIDC).
func enrollRows(ctx context.Context, a *apply, net *network, p *raftv1.EnrollDevice, tokID string,
	userID, profileID, replaces sql.NullString, state string, restrictedUntil any) error {
	now := p.GetTimeMs()
	// Name and keys must be free. The schema checks them again.
	var n int
	if err := deviceNameFree(ctx, a, net.id, p.GetName(), ""); err != nil {
		return err
	}
	if err := a.tx.QueryRowContext(ctx, `SELECT count(*) FROM devices WHERE nebula_pubkey = ? OR signing_pubkey = ?`,
		p.GetNebulaPubkey(), p.GetSigningPubkey()).Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return reject("a key of the device is in use")
	}
	if userID.Valid {
		if err := checkDeviceLimit(ctx, a, userID.String, now); err != nil {
			return err
		}
	}

	// Address.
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
	if host < FirstDeviceHost {
		return reject("host number %d is for nodes", host)
	}
	// The fixed address of a token (plan 31, question 168): the device of the token gets only it, and no other
	// device gets it while the token is valid.
	var leaseHolder string
	switch err := a.tx.QueryRowContext(ctx, `SELECT node_id FROM ip_leases WHERE network_id = ? AND host_number = ?`,
		net.id, host).Scan(&leaseHolder); {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if th, ok, err := TokenAddress(ctx, a.tx, p.GetTokenHash()); err != nil {
		return err
	} else if ok && th != host {
		return reject("token %s has a fixed address: the address of the token, not host number %d", tokID, host)
	} else if ok && leaseHolder != "" {
		// Question 175: the address waits until the node of the lease releases it (ReleaseLeaseHost), also when
		// that node submits the join: only its lease loop knows its queue.
		return reject("host number %d of token %s is in the IP pool lease of node %s: it waits for the release by "+
			"that node", host, tokID, leaseHolder)
	} else if !ok {
		var other string
		switch err := a.tx.QueryRowContext(ctx, `SELECT id FROM tokens WHERE network_id = ? AND host_number = ?`+validToken,
			net.id, host, now).Scan(&other); {
		case err == nil && leaseHolder != "" && leaseHolder == a.env.GetSigner():
			// Question 175: an offline enrollment of the node from its own lease (its queue) wins over a token that
			// reserved the address later; the token is revoked (as a refusal of ReleaseLeaseHost).
			if _, err := a.tx.ExecContext(ctx, `UPDATE tokens SET revoked_ms = ? WHERE id = ?`, max(now, 1), other); err != nil {
				return err
			}
		case err == nil:
			return reject("host number %d is reserved by token %s", host, other)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
	}
	// An address of an IP pool lease (plans/07): only for its node; the use ends the lease of the address.
	var leasedTo string
	switch err := a.tx.QueryRowContext(ctx, `SELECT node_id FROM ip_leases WHERE network_id = ? AND host_number = ?`,
		net.id, host).Scan(&leasedTo); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	case leasedTo != a.env.GetSigner():
		return reject("host number %d is in the IP pool lease of node %s", host, leasedTo)
	default:
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM ip_leases WHERE network_id = ? AND host_number = ?`, net.id, host); err != nil {
			return err
		}
		// Question 660: a device of the local queue of the node commits; its certificate of the queue has the name of
		// the enroller and the groups of the token (recordReductions).
		a.queued = append(a.queued, queuedCommit{device: p.GetDeviceId(), token: tokID})
	}

	// A token that replaces a revoked device (question 168): the name of the old device.
	name := p.GetName()
	if replaces.Valid {
		if err := a.tx.QueryRowContext(ctx, `SELECT name FROM devices WHERE id = ?`, replaces.String).Scan(&name); err != nil {
			return err
		}
		var other string
		switch err := a.tx.QueryRowContext(ctx, `SELECT id FROM devices WHERE network_id = ? AND name = ? AND state <> 'revoked'`,
			net.id, name).Scan(&other); {
		case err == nil:
			return reject("device %s has the name %s of the replaced device", other, name)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
	}

	// Writes. The device row comes first: the allocation refers to it.
	keyID := sign.DeviceKey(p.GetSigningPubkey()).ID()
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO devices (id, network_id, name, owner_user_id, owner_profile_id,
		state, nebula_pubkey, signing_pubkey, signing_key_id, key_epoch, host_number, ip4, ip6, created_ms,
		suspended_with_owner, restricted_until_ms, state_since_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 0, ?, ?)`,
		p.GetDeviceId(), net.id, name, userID, profileID, state, p.GetNebulaPubkey(), p.GetSigningPubkey(),
		keyID[:], host, ip4.String(), ip6.String(), now, restrictedUntil, now); err != nil {
		return err
	}
	// Release 0.33 (plan 41 §2.3): a device that waits for an approval is a webhook event (the name: the joiner chose it).
	if state == "pending" || state == "quarantined" {
		if err := webhookEvent(ctx, a, net.id, EventDevicePending, now, "",
			WebhookObject{Type: "device", ID: p.GetDeviceId(), Name: name}); err != nil {
			return err
		}
	}
	// The address of a replaced device is free in its reuse time: its certificates are on the blocklist.
	if err := allocateDeviceHost(ctx, a, net.id, host, p.GetDeviceId(), now, replaces.Valid); err != nil {
		return err
	}
	if replaces.Valid {
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO device_groups (device_id, group_id)
			SELECT ?, group_id FROM device_groups WHERE device_id = ?`, p.GetDeviceId(), replaces.String); err != nil {
			return err
		}
	}
	a.joined = p.GetDeviceId()
	if err := joinGrace(ctx, a); err != nil {
		return err
	}
	if tokID == "" {
		return nil
	}
	_, err = a.tx.ExecContext(ctx, `UPDATE tokens SET uses = uses + 1 WHERE id = ?`, tokID)
	return err
}

// joinGrace writes the grace period after a join of each required gatekeeper of the device that this entry enrolled, from
// the time of the state (plan 79 §4.6, question 664); the step ends it. An enrollment with a login calls it again after
// the identity rules, which can put the device into a scope.
func joinGrace(ctx context.Context, a *apply) error {
	if open, err := gateOpen(ctx, a, featureGatekeeper); err != nil || !open {
		return err
	}
	_, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO gatekeeper_join_grace (gatekeeper_id, device_id, until_ms)
		SELECT g.id, s.device_id, ? + g.join_grace_ms FROM gatekeeper_scope s JOIN gatekeepers g ON g.id = s.gatekeeper_id
		WHERE s.device_id = ? AND g.mode = 'required' AND g.join_grace_ms > 0`, a.hwm, a.joined)
	return err
}

// checkTokenProof checks the proof of the token (F21 of the security review): a token with a proof key needs the
// EnrollBody of the device, signed by the key from the token value, for the same token, name and keys. A node has
// only the hash of the token; it can not make the proof. A token without the key (the owner invitation of server
// init and of a restore) needs none.
func checkTokenProof(ctx context.Context, a *apply, p *raftv1.EnrollDevice, key []byte) error {
	if len(key) == 0 {
		return nil
	}
	pub := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}
	if err := sign.VerifyAll(sign.PurposeEnrollToken, &signv1.Signed{Body: p.GetEnrollBody(), Signatures: p.GetTokenProof()},
		pub); err != nil {
		return reject("token proof: %v", err)
	}
	b := &apiv1.EnrollBody{}
	if err := proto.Unmarshal(p.GetEnrollBody(), b); err != nil {
		return reject("token proof: malformed enrollment body")
	}
	switch {
	case !bytes.Equal(b.GetTokenHash(), p.GetTokenHash()), b.GetDeviceName() != p.GetName(),
		!bytes.Equal(b.GetNebulaPubkey(), p.GetNebulaPubkey()), !bytes.Equal(b.GetSigningPubkey(), p.GetSigningPubkey()):
		return reject("token proof: the proof is for another token, name or key")
	case abs(b.GetTimeMs()-p.GetTimeMs()) > maxClockSkewMs:
		return reject("token proof: the time of the proof is outside the permitted clock difference")
	}
	return nil
}
