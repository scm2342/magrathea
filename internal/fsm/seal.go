package fsm

// The seal of an entry (release 0.14, F08 and F20 of the security review): the node that submits an entry signs the
// whole envelope (the type, the version, the signer, the payload, its ID and its time). The state machine keeps the
// digests of the recent seals and the newest time (the high-water mark of the time of the commands).

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

const (
	// timeToleranceMs: an entry or a decision can be this much older than the newest time of the state (the clocks
	// of the nodes, plans/16).
	timeToleranceMs = 10 * 60_000
	// sealKeepMs: the digests of the seals stay this long after the newest time (longer than the tolerance: a
	// replay inside the tolerance is a second digest).
	sealKeepMs = 24 * 3600_000
)

// checkSeal checks the seal of the entry; it records the digest and sets a.hwm (the newest time before this entry).
// The first entry (InitNetwork) has no seal: the node is not in the state yet.
func checkSeal(ctx context.Context, a *apply) error {
	if a.env.GetType() == raftv1.CommandType_COMMAND_TYPE_INIT_NETWORK {
		return nil
	}
	a.sealed = true
	// A restore (RecoverCluster version 2): the new node is not in the state yet; its request has its key.
	key, err := restoreSealKey(a.env)
	if err != nil {
		return reject("seal: %v", err)
	}
	if key == nil {
		err = a.tx.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ? AND state = 'active'`,
			a.env.GetSubmitter()).Scan(&key)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return reject("seal: the submitter %q is not an active node", a.env.GetSubmitter())
	}
	if err != nil {
		return err
	}
	e := proto.Clone(a.env).(*raftv1.Envelope)
	e.SubmitterSignatures = nil
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(e)
	if err != nil {
		return reject("seal: %v", err)
	}
	pub := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: key}
	if err := sign.VerifyAll(sign.PurposeRaftEnvelope, &signv1.Signed{Body: body,
		Signatures: a.env.GetSubmitterSignatures()}, pub); err != nil {
		return reject("seal: signature: %v", err)
	}
	if err := a.tx.QueryRowContext(ctx, `SELECT coalesce(max(time_ms), 0) FROM envelope_seen`).Scan(&a.hwm); err != nil {
		return err
	}
	ms := a.env.GetSubmittedMs()
	if ms <= 0 || ms < a.hwm-timeToleranceMs {
		return reject("the entry (time %d) is older than the time of the state (%d) minus the tolerance", ms, a.hwm)
	}
	d := sha256.Sum256(body)
	if err := a.seen(ctx, d, ms, "replay of an entry"); err != nil {
		return err
	}
	_, err = a.tx.ExecContext(ctx, `DELETE FROM envelope_seen WHERE time_ms < ?`, max(a.hwm, ms)-sealKeepMs)
	return err
}

// seen records a digest; a digest that is there already is the rejection what.
func (a *apply) seen(ctx context.Context, d [32]byte, ms int64, what string) error {
	res, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO envelope_seen VALUES (?, ?)`, d[:], ms)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return reject("%s", what)
	}
	return nil
}

// fresh checks the time of a decision (a change set, an approval, an enrollment, a credential change; F20): it can
// not be much older than the newest time of the state.
func (a *apply) fresh(now int64) error {
	if a.sealed && now < a.hwm-timeToleranceMs {
		return reject("the time of the command (%d) is older than the time of the state (%d) minus the tolerance", now, a.hwm)
	}
	return nil
}

// notAhead refuses a time of a command that is more than the tolerance after the time of the seal of its node (S-69):
// fresh is only a lower bound, and a lease with a time years ahead would never end.
func (a *apply) notAhead(ms int64) error {
	if a.sealed && ms > a.env.GetSubmittedMs()+timeToleranceMs {
		return reject("the time of the command (%d) is more than the tolerance after the time of the seal (%d)", ms,
			a.env.GetSubmittedMs())
	}
	return nil
}

// activeCredentialNode reports whether the node is an active credential node (a lease of another node is free, S-69).
func activeCredentialNode(ctx context.Context, a *apply, node string) (bool, error) {
	var ok bool
	err := a.tx.QueryRowContext(ctx, `SELECT count(*) > 0 FROM nodes WHERE id = ? AND state = 'active' AND credentials = 1`,
		node).Scan(&ok)
	return ok, err
}

// sealedBy checks that a node command comes from its own node (F08): the signer is the submitter.
func (a *apply) sealedBy() error {
	if a.sealed && a.env.GetSigner() != a.env.GetSubmitter() {
		return reject("seal: the node %q submits a command of %q", a.env.GetSubmitter(), a.env.GetSigner())
	}
	return nil
}
