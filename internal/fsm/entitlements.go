package fsm

// The entitlements of ADR-0052 (release 0.18, question 178): each voter signs what the signer of a node may issue for
// a device. The state machine keeps the newest signature of each voter, when it is a voter of the current manifest
// and the content is the content of the state.

import (
	"context"
	"database/sql"
	"errors"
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
	if n := len(p.GetEntitlements()); n == 0 || n > MaxEntitlementsBatch {
		return reject("%d entitlements in the batch (1 to %d)", n, MaxEntitlementsBatch)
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
			if err := reduceOverwritten(ctx, a, &bounds, want, e); err != nil {
				return err
			}
		}
		// The newest signature of each voter stays.
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO entitlement_signatures (subject_id, node_id, time_ms, valid_until_ms,
			signed) VALUES (?, ?, ?, ?, ?) ON CONFLICT (subject_id, node_id) DO UPDATE SET time_ms = excluded.time_ms,
			valid_until_ms = excluded.valid_until_ms, signed = excluded.signed WHERE excluded.time_ms > time_ms`,
			e.GetSubjectId(), e.GetVoterId(), e.GetTimeMs(), e.GetValidUntilMs(), mustMarshal(s)); err != nil {
			return err
		}
	}
	return nil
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
