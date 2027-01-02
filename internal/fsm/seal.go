package fsm

// The seal of an entry (release 0.14, F08 and F20 of the security review): the node that submits an entry signs the
// whole envelope (the type, the version, the signer, the payload, its ID and its time). The state machine keeps the
// digests of the recent seals and the newest time (the high-water mark of the time of the commands).

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"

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
	// sealAheadMs: a seal counts at most this much after the time that a majority gave (boundedSealTime). The voters
	// sign the start of each hour, so a healthy network needs approximately 1 hour; the rest is for statements that
	// failed.
	sealAheadMs = 3 * 3600_000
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
	// S-177: with the gate (or after it opened once: the floor is there), the time of the state comes from a majority
	// of the nodes; else it is the newest seal time of all entries, which one node with a time ahead can set.
	majority, err := sealTimesActive(ctx, a.tx)
	if err != nil {
		return err
	}
	if !majority {
		if majority, err = fixes0392(ctx, a); err != nil {
			return err
		}
		if majority {
			if _, err := a.tx.ExecContext(ctx, `INSERT INTO seal_times
				SELECT '', coalesce(max(time_ms), 0) FROM envelope_seen`); err != nil {
				return err
			}
		}
	}
	if a.hwm, err = stateTime(ctx, a.tx, majority); err != nil {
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
	if !majority {
		_, err = a.tx.ExecContext(ctx, `DELETE FROM envelope_seen WHERE time_ms < ?`, max(a.hwm, ms)-sealKeepMs)
		return err
	}
	if _, err := a.tx.ExecContext(ctx, `INSERT INTO seal_times VALUES (?, ?)
		ON CONFLICT (node_id) DO UPDATE SET time_ms = max(time_ms, excluded.time_ms)`, a.env.GetSubmitter(), ms); err != nil {
		return err
	}
	// The digests stay sealKeepMs after the time of the state: an entry ahead does not delete them.
	_, err = a.tx.ExecContext(ctx, `DELETE FROM envelope_seen WHERE time_ms < ?`, a.hwm-sealKeepMs)
	return err
}

// sealTimesActive reports whether the time of the state comes from the seal times of the nodes (S-177): the floor is
// there after the gate check/fixes-0.39.2 opened once.
func sealTimesActive(ctx context.Context, q querier) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT count(*) > 0 FROM seal_times WHERE node_id = ''`).Scan(&ok)
	return ok, err
}

// stateTime is the time of the state. majority (S-177): the newest seal time that more than half of the active nodes
// reached, at least the floor; one node can not move it. Else: the newest seal time of all entries.
func stateTime(ctx context.Context, q querier, majority bool) (int64, error) {
	var ms int64
	if !majority {
		err := q.QueryRowContext(ctx, `SELECT coalesce(max(time_ms), 0) FROM envelope_seen`).Scan(&ms)
		return ms, err
	}
	err := q.QueryRowContext(ctx, `SELECT max(
			(SELECT time_ms FROM seal_times WHERE node_id = ''),
			coalesce((SELECT s.time_ms FROM seal_times s JOIN nodes n ON n.id = s.node_id AND n.state = 'active'
				ORDER BY s.time_ms DESC LIMIT 1 OFFSET (SELECT count(*) / 2 FROM nodes WHERE state = 'active')), 0))`).
		Scan(&ms)
	return ms, err
}

// StateTime is the time of the state (the same on each node at the same index): the time of the newest entries
// that a majority of the nodes sealed (S-177), or the newest seal time before the gate check/fixes-0.39.2.
func StateTime(ctx context.Context, q querier) (int64, error) {
	majority, err := sealTimesActive(ctx, q)
	if err != nil {
		return 0, err
	}
	return stateTime(ctx, q, majority)
}

// boundedSealTime is the time of the seal of this entry when it is later than the time of the state, for an end that
// must not be too early (S-692). In a quiet network the time of the state is old: a follower without devices seals only
// its signature renewals (each 6 hours with the defaults, each 5 days with the longest validity), and a node that is
// off or not a voter can seal nothing for a longer time. One node selects its seal, so the seal counts only up to
// sealAheadMs after a time that a majority gave: the time of the state, or the hourly statement of the voters (the last
// consent step).
func boundedSealTime(ctx context.Context, a *apply) (int64, error) {
	t := identityTime(a)
	var step int64
	if err := a.tx.QueryRowContext(ctx, `SELECT coalesce(max(consent_step_ms), 0) FROM networks`).Scan(&step); err != nil {
		return 0, err
	}
	return max(t, min(a.env.GetSubmittedMs(), max(t, step)+sealAheadMs)), nil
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

// SealAhead refuses an entry with a seal time more than the tolerance after now (S-177): the leader checks the
// entries that a follower forwards. The state machine can not use a clock; this check of the leader also finds a
// wrong clock of an honest node, with a clear error.
func SealAhead(entry []byte, now time.Time) error {
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(entry, env); err != nil {
		return nil // the state machine refuses it
	}
	if ms := env.GetSubmittedMs(); ms > now.UnixMilli()+timeToleranceMs {
		return fmt.Errorf("the seal time of the entry is %s after the clock of the leader (check the clocks of the "+
			"server nodes)", time.Duration(ms-now.UnixMilli())*time.Millisecond)
	}
	return nil
}
