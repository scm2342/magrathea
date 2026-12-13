# hashicorp/raft v1.8.0: the pipeline of the replication can block forever

A bug report for `github.com/hashicorp/raft`. Magrathea does not patch Raft: it turns the pipeline off (`noPipeline`
in `internal/raftnode/node.go`). Remove that workaround only when an upstream release fixes the bug, and then run
`TestNoPipelineReplication` with the change of its expectation.

Upstream (checked 2026-12-13): the issue hashicorp/raft#612 has the same symptom, and its comments of 2026-10-27 and
2026-10-28 give the same cause. The pull request hashicorp/raft#739 ("Close the pipeline when pipelineDecode returns
early", the second fix below) is open and not merged. The newest release is v1.8.0: it has the bug. Other projects
also turned the pipeline off (Grafana Pyroscope). Thus Magrathea does not report the bug again.

## Symptom

The leader stops the replication to one follower. The follower gets heartbeats, thus it does not start an election,
but it gets no new entries. A cluster of 3 nodes still commits with the leader and the other follower. When both
followers are blocked, no entry commits. `Raft.Shutdown` of the leader does not return.

Found in the unit test `TestOldClusterAfterRecovery` of `internal/raftnode` (one hang in about 20 runs of the full
check, under load). The stack after the test timeout of 30 minutes:

```text
goroutine 934 [sync.WaitGroup.Wait, 29 minutes]:
  raft.(*raftState).waitShutdown       state.go:154
  raft.(*shutdownFuture).Error         future.go:175
goroutine 1488 [select, 29 minutes]:
  raft.(*netPipeline).decodeResponses  net_transport.go:849   (the send to doneCh)
goroutine 218 [select, 29 minutes]:
  raft.(*netPipeline).AppendEntries    net_transport.go:882   (the send to inprogressCh)
  raft.(*Raft).pipelineSend            replication.go:520
  raft.(*Raft).pipelineReplicate       replication.go:497     (the case randomTimeout(CommitTimeout))
  raft.(*Raft).replicate               replication.go:188
```

The goroutine of `pipelineDecode` is not in the stack: it stopped.

## Cause

1. `pipelineReplicate` starts `pipelineDecode`, which reads the answers from `pipeline.Consumer()` (`doneCh`).
2. `pipelineDecode` returns when an answer has a newer term (`resp.Term > req.Term`) or is not successful
   (`!resp.Success`, for example a log that does not match after a restart or a recovery). It closes `finishCh`.
3. `netPipeline.decodeResponses` decodes the next answer and blocks on the send to `doneCh`: nothing reads it now.
4. The send loop of `pipelineReplicate` selects between `finishCh`, `triggerCh`, `triggerDeferErrorCh` and
   `randomTimeout(CommitTimeout)`. When it selects a send case, `netPipeline.AppendEntries` writes the RPC and blocks
   on the send to `inprogressCh`: `decodeResponses` does not read it.
5. The only exit of that send is `shutdownCh` of the pipeline. `pipeline.Close()` closes it, but the deferred close
   runs only after the send loop ends. The loop does not end.

With the default `MaxRPCsInFlight` of 2 (`DefaultMaxRPCsInFlight`), `inprogressCh` and `doneCh` have no buffer
(`maxInFlight-2`). Thus one send after the stop of `pipelineDecode` is enough. A larger `MaxRPCsInFlight` makes the
window smaller, but does not close it.

The heartbeats go through a different goroutine and the normal RPC, thus the follower stays a follower. The
`stopCh` of the follower replication is read only by the send loop, thus `Shutdown` waits for it forever.

## Possible fixes upstream

- `pipelineSend` (or `netPipeline.AppendEntries`) also selects on `finishCh` of the decoder and stops the send.
- Or `pipelineDecode` closes the pipeline before it returns, so that `shutdownCh` unblocks the sender.

## Workaround in Magrathea

`raftnode.Open` wraps the `*raft.NetworkTransport` in `noPipeline`. Its `AppendEntriesPipeline` returns
`raft.ErrPipelineReplicationNotSupported`, and Raft uses the normal replication: each `AppendEntries` waits for its
answer. The embedded pointer keeps `WithClose` and `WithPreVote`. The cost is a lower throughput of the replication
to a follower, which the rate of changes of a Magrathea network does not need. Test: `TestNoPipelineReplication`.
