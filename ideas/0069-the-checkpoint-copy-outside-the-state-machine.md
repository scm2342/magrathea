# IDEA-0069: The copy of the checkpoint outside the goroutine of the state machine

- Status: New
- Date: 2026-12-27
- Related ADRs: ADR-0042 (no change of the decision: the same index, the same state hash, the same attestations)

## Idea

Release 0.57 calculates the state hash of a checkpoint outside the goroutine of the state machine (question 618, option
A; plan 70 §6). The copy (`VACUUM INTO`) stays in it. Option B also moves the copy: a second connection opens a read
transaction exactly at the index of the checkpoint, the state machine continues, and the copy reads that old state.

## Reason

With option A, no entry applies during the copy: 0.5 s at 5000 devices with 200,000 audit events, and 1.2 s with
1,000,000 (the measurement of plan 70 §6, on a fast host). Option B removes almost all of this pause.

## Notes

- The risk: the read transaction must start before the next entry applies. An error here gives a copy of a different
  index, and thus a different state hash: the voters then do not attest the same state.
- The WAL file grows during the copy, because the open read transaction stops its checkpoint.
- Examine this idea when the metric `magrathea_raft_checkpoint_seconds` of a network, or the benchmark at the stated
  scale, shows a copy above 1 s.
