package raftnode

// ADR-0063: the log of an old voter and the log of the recovered cluster can differ in entries that each cluster
// committed. Raft assumes that this never happens: a follower deletes the conflicting suffix of its log, but its
// state machine keeps the entries that it applied, and it skips the entries of the leader up to its applied index.
// Two controls make the difference visible:
//
//   - Recover raises the term by recoveryTermGap, so that each entry of the recovered cluster has a higher term than
//     each entry of an old cluster. Without it, the two clusters can write the same term at the same index, and Raft
//     takes the entries of the leader as equal (the log matching property).
//   - divergeGuard refuses the deletion of applied entries from the end of the log. The node keeps its state and
//     Raft goes on; Diverged tells the node, which asks the other nodes for a newer manifest (the guard of
//     servernode). Only a newer manifest of the root makes the node an old voter (S-45: Raft does not check that the
//     sender of an AppendEntries is the leader, so a compromised voter can send a conflict).

import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/hashicorp/raft"
)

// recoveryTermGap is the increase of the term at a recovery. An old cluster increases its term by one for each
// election (pre-vote stops the elections of a node without a quorum); it can not make so many elections.
const recoveryTermGap = 1 << 32

// keyCurrentTerm is the key of the current term of hashicorp/raft in the stable store.
var keyCurrentTerm = []byte("CurrentTerm")

// ErrDiverged: the leader replaces entries that this node applied. The log of this node differs from the log of the
// sender (an old voter after a recovery, ADR-0063, or a compromised voter).
var ErrDiverged = errors.New("raftnode: a node replaces entries that this node applied: the log of this node " +
	"differs from its log (an old voter after a recovery?)")

// divergeGuard is the log store of Raft with the check of ErrDiverged.
type divergeGuard struct {
	raft.LogStore
	applied  atomic.Pointer[func() uint64] // nil until Raft runs
	restored *atomic.Bool                  // set by the restore of a snapshot (adapter)
	diverged chan error                    // the last refusal (buffer 1; the node reads it)
}

// DeleteRange refuses the deletion of applied entries at the end of the log (a conflict of the log with the sender).
// A compaction (not to the end) is permitted, and the removal of all entries after the restore of a snapshot of the
// leader (S-58: also when a conflict starts at the first index, it is refused).
func (g *divergeGuard) DeleteRange(lo, hi uint64) error {
	f := g.applied.Load()
	if f == nil {
		return g.LogStore.DeleteRange(lo, hi)
	}
	last, err := g.LastIndex()
	if err != nil {
		return err
	}
	if hi < last {
		return g.LogStore.DeleteRange(lo, hi) // a compaction
	}
	if g.restored != nil && g.restored.CompareAndSwap(true, false) {
		return g.LogStore.DeleteRange(lo, hi) // the old entries after the snapshot of the leader
	}
	if applied := (*f)(); lo <= applied {
		err := fmt.Errorf("%w (it replaces the entries from %d; applied %d)", ErrDiverged, lo, applied)
		select {
		case g.diverged <- err:
		default:
		}
		return err
	}
	return g.LogStore.DeleteRange(lo, hi)
}

// IsMonotonic keeps the property of raft-wal (raft.MonotonicLogStore): after a snapshot of the leader, Raft removes
// all entries, because raft-wal can not have gaps.
func (g *divergeGuard) IsMonotonic() bool {
	m, ok := g.LogStore.(raft.MonotonicLogStore)
	return ok && m.IsMonotonic()
}

// raiseTerm adds recoveryTermGap to the current term in the stable store.
func raiseTerm(s raft.StableStore) error {
	t, err := s.GetUint64(keyCurrentTerm) // 0 when it is not set
	if err != nil {
		return err
	}
	return s.SetUint64(keyCurrentTerm, t+recoveryTermGap)
}
