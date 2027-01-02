package fsm

// The entitlements of ADR-0052 (release 0.18, question 178): each voter signs what the signer of a node may issue for
// a device. The state machine keeps the newest signature of each voter, when it is a voter of the current manifest
// and the content is the content of the state.

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// featureEntitlements: the manifest operations compare the switch of the entitlements (release 0.18).
const featureEntitlements = "check/entitlements"

// MaxEntitlementsBatch is the largest number of signatures of one SignEntitlements.
const MaxEntitlementsBatch = 500

func applySignEntitlements(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.SignEntitlements{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed SignEntitlements")
	}
	// Plan 79 §4.11: the statements of the device keys only after the gate; before it, a node ignores them (as a node
	// of 0.59, which does not know the field).
	gate, err := gateOpen(ctx, a, featureGatekeeper)
	if err != nil {
		return err
	}
	keys := p.GetDeviceKeys()
	if !gate {
		keys = nil
	}
	if n := len(p.GetEntitlements()); n+len(keys) == 0 || n > MaxEntitlementsBatch || len(keys) > MaxEntitlementsBatch {
		return reject("%d entitlements and %d statements of device keys in the batch (1 to %d of each)", n, len(keys),
			MaxEntitlementsBatch)
	}
	chain, err := loadChain(ctx, a, net.id)
	if err != nil {
		return err
	}
	// The voter is the node that submits: its vote key of the current manifest.
	var key []byte
	for _, n := range chain.Current().GetNodes() {
		if n.GetId() == a.env.GetSigner() && n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			key = manifest.VoteKey(n)
		}
	}
	if key == nil {
		return reject("SignEntitlements: %s is not a voter of the current manifest", a.env.GetSigner())
	}
	vote := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}
	// Plan 77 §4.2: the signature that a new one overwrites is compared with the current content first.
	identity, err := identityCertOn(ctx, a)
	if err != nil {
		return err
	}
	// S-691: with the gate, the time of a signature has an upper bound, and a stored signature that is ahead of this
	// entry (the clock of the leader was ahead: no other node checks its seal) does not block the new one.
	fixes, err := gateOpen(ctx, a, FeatureFixes060)
	if err != nil {
		return err
	}
	ahead := int64(math.MaxInt64)
	if fixes {
		ahead = a.env.GetSubmittedMs() + timeToleranceMs
	}
	var bounds identityBounds
	for i, s := range p.GetEntitlements() {
		e := &raftv1.Entitlement{}
		if err := proto.Unmarshal(s.GetBody(), e); err != nil {
			return reject("entitlement %d: malformed", i)
		}
		if err := sign.VerifyAll(sign.PurposeEntitlement, s, vote); err != nil {
			return reject("entitlement %d: the signature of the voter: %v", i, err)
		}
		if e.GetVoterId() != a.env.GetSigner() || e.GetNetworkId() != net.id {
			return reject("entitlement %d: of another voter or network", i)
		}
		if err := a.fresh(e.GetTimeMs()); err != nil {
			return err
		}
		if fixes {
			if err := a.notAhead(e.GetTimeMs()); err != nil {
				return err
			}
		}
		want, err := statemodel.Entitlement(ctx, a.tx, e.GetSubjectId())
		if err != nil {
			return err
		}
		if !statemodel.SameEntitlement(want, e) {
			return reject("entitlement %d of %s: not the content of the state", i, e.GetSubjectId())
		}
		validity, err := statemodel.EntitlementValidity(ctx, a.tx, e.GetSubjectId())
		if err != nil {
			return err
		}
		if end, most := e.GetValidUntilMs(), statemodel.SignedValidity(validity); end <= e.GetTimeMs() || end > e.GetTimeMs()+most.Milliseconds() {
			return reject("entitlement %d of %s: the end %d (at most %s after its time)", i, e.GetSubjectId(), end, most)
		}
		if identity {
			if err := reduceOverwritten(ctx, a, &bounds, want, e, ahead); err != nil {
				return err
			}
		}
		// The newest signature of each voter stays.
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO entitlement_signatures (subject_id, node_id, time_ms, valid_until_ms,
			signed) VALUES (?, ?, ?, ?, ?) ON CONFLICT (subject_id, node_id) DO UPDATE SET time_ms = excluded.time_ms,
			valid_until_ms = excluded.valid_until_ms, signed = excluded.signed
			WHERE excluded.time_ms > time_ms OR time_ms > ?`, e.GetSubjectId(), e.GetVoterId(), e.GetTimeMs(),
			e.GetValidUntilMs(), mustMarshal(s), ahead); err != nil {
			return err
		}
	}
	return applyDeviceKeys(ctx, a, net.id, vote, keys)
}

// applyDeviceKeys stores the statements of the voter of the envelope on the device keys (plan 79 §4.11). A statement
// with a false signature, of another voter or network, with a time outside the tolerance or a wrong validity refuses
// the command. A statement whose content is not the state any more (a key rotation, a device that left the scope or is
// not active) is ignored: the voter signs again in its next round.
func applyDeviceKeys(ctx context.Context, a *apply, networkID string, vote sign.PublicKey, keys []*signv1.Signed) error {
	for i, s := range keys {
		st := &signv1.DeviceKeyStatement{}
		if err := proto.Unmarshal(s.GetBody(), st); err != nil {
			return reject("device key %d: malformed", i)
		}
		if err := sign.VerifyAll(sign.PurposeDeviceKey, s, vote); err != nil {
			return reject("device key %d: the signature of the voter: %v", i, err)
		}
		if st.GetVersion() != statemodel.DeviceKeyVersion || st.GetVoterId() != a.env.GetSigner() ||
			st.GetNetworkId() != networkID {
			return reject("device key %d: of another version, voter or network", i)
		}
		if err := a.fresh(st.GetTimeMs()); err != nil {
			return err
		}
		if err := a.notAhead(st.GetTimeMs()); err != nil {
			return err
		}
		validity, err := statemodel.EntitlementValidity(ctx, a.tx, st.GetDeviceId())
		if err != nil {
			return err
		}
		if end, most := st.GetValidUntilMs(), statemodel.SignedValidity(validity); end <= st.GetTimeMs() ||
			end > st.GetTimeMs()+most.Milliseconds() {
			return reject("device key %d of %s: the end %d (at most %s after its time)", i, st.GetDeviceId(), end, most)
		}
		want, err := statemodel.DeviceKey(ctx, a.tx, st.GetDeviceId())
		if err != nil {
			return err
		}
		if !statemodel.SameDeviceKey(want, st) {
			continue // not the state now: no row
		}
		// The newest statement of each voter stays; a statement of the current key epoch replaces one of an older epoch,
		// and one with a time ahead of this entry (S-691).
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO device_key_signatures (device_id, voter_id, key_epoch, time_ms,
			valid_until_ms, signed) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (device_id, voter_id) DO UPDATE SET
			key_epoch = excluded.key_epoch, time_ms = excluded.time_ms, valid_until_ms = excluded.valid_until_ms,
			signed = excluded.signed WHERE excluded.time_ms > time_ms OR excluded.key_epoch != key_epoch OR time_ms > ?`,
			st.GetDeviceId(), st.GetVoterId(), st.GetKeyEpoch(), st.GetTimeMs(), st.GetValidUntilMs(), mustMarshal(s),
			a.env.GetSubmittedMs()+timeToleranceMs); err != nil {
			return err
		}
	}
	return nil
}

// DeviceKeyStatements returns the statements of the voters on the current device key of the device that are valid at
// now, with the voter of each one (plan 79 §4.11). A caller counts only the voters of its manifest.
func DeviceKeyStatements(ctx context.Context, q querier, deviceID string, now time.Time) (map[string]*signv1.Signed, error) {
	want, err := statemodel.DeviceKey(ctx, q, deviceID)
	if err != nil || want == nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT voter_id, signed FROM device_key_signatures WHERE device_id = ?
		AND valid_until_ms > ? ORDER BY voter_id`, deviceID, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*signv1.Signed{}
	for rows.Next() {
		var voter string
		var raw []byte
		if err := rows.Scan(&voter, &raw); err != nil {
			return nil, err
		}
		s, st := &signv1.Signed{}, &signv1.DeviceKeyStatement{}
		if proto.Unmarshal(raw, s) != nil || proto.Unmarshal(s.GetBody(), st) != nil || !statemodel.SameDeviceKey(want, st) ||
			st.GetVoterId() != voter {
			continue // an older key
		}
		out[voter] = s
	}
	return out, rows.Err()
}

// OwnDeviceKey returns the newest statement of the voter on the device key of the device (nil: none).
func OwnDeviceKey(ctx context.Context, q querier, deviceID, nodeID string) (*signv1.DeviceKeyStatement, *signv1.Signed, error) {
	var raw []byte
	err := q.QueryRowContext(ctx, `SELECT signed FROM device_key_signatures WHERE device_id = ? AND voter_id = ?`,
		deviceID, nodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	s, st := &signv1.Signed{}, &signv1.DeviceKeyStatement{}
	if proto.Unmarshal(raw, s) != nil || proto.Unmarshal(s.GetBody(), st) != nil {
		return nil, nil, nil
	}
	return st, s, nil
}

func mustMarshal(m proto.Message) []byte {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err) // a message of this binary
	}
	return b
}

// EntitlementSignatures returns the signatures of the voters on the current content of the entitlement of the
// device that are valid at now (the input of the signer, ADR-0052), and the content. A signer counts the ones of
// the voters of its manifest.
func EntitlementSignatures(ctx context.Context, q querier, deviceID string, now time.Time) (*raftv1.Entitlement, []*signv1.Signed, error) {
	want, err := statemodel.Entitlement(ctx, q, deviceID)
	if err != nil || want == nil {
		return nil, nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT signed FROM entitlement_signatures WHERE subject_id = ? AND valid_until_ms > ?
		ORDER BY node_id`, deviceID, now.UnixMilli())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var out []*signv1.Signed
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, nil, err
		}
		s, e := &signv1.Signed{}, &raftv1.Entitlement{}
		if proto.Unmarshal(raw, s) != nil || proto.Unmarshal(s.GetBody(), e) != nil || !statemodel.SameEntitlement(want, e) {
			continue // an older content
		}
		out = append(out, s)
	}
	return want, out, rows.Err()
}

// OwnEntitlement returns the newest signature of the voter on the entitlement of the device (nil: none).
func OwnEntitlement(ctx context.Context, q querier, deviceID, nodeID string) (*raftv1.Entitlement, error) {
	e, _, err := OwnEntitlementSigned(ctx, q, deviceID, nodeID)
	return e, err
}

// OwnEntitlementSigned is OwnEntitlement with the signed message, so that the voter can check that the signature is of
// its current vote key (after a rotation of the node keys, the stored signatures are of the old key).
func OwnEntitlementSigned(ctx context.Context, q querier, deviceID, nodeID string) (*raftv1.Entitlement, *signv1.Signed, error) {
	var raw []byte
	err := q.QueryRowContext(ctx, `SELECT signed FROM entitlement_signatures WHERE subject_id = ? AND node_id = ?`,
		deviceID, nodeID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	s, e := &signv1.Signed{}, &raftv1.Entitlement{}
	if err := proto.Unmarshal(raw, s); err != nil {
		return nil, nil, err
	}
	if err := proto.Unmarshal(s.GetBody(), e); err != nil {
		return nil, nil, err
	}
	return e, s, nil
}
