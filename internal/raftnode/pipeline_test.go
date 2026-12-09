package raftnode

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// The transport without the pipeline keeps the optional interfaces of the network transport: Raft closes it at the
// shutdown, and it sends the pre-votes.
var (
	_ raft.WithClose   = noPipeline{}
	_ raft.WithPreVote = noPipeline{}
)

// lockedBuffer is a log that several goroutines write.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestNoPipelineReplication: the leader replicates to a follower over the network transport without the pipeline of
// hashicorp/raft. In v1.8.0 the sender of the pipeline can block forever after its decoder stops (a stale term or a
// rejected entry): the follower then gets no more entries, and the shutdown of the leader hangs
// (third_party/raft-pipeline-deadlock.md).
func TestNoPipelineReplication(t *testing.T) {
	log := &lockedBuffer{}
	p := &peers{pins: map[string][]byte{}, addrs: map[string]string{}, log: log}
	n1 := startClusterNode(t, p, "nod_1", true)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := n1.n.WaitLeader(ctx); err != nil {
		t.Fatal(err)
	}
	n2 := startClusterNode(t, p, "nod_2", false)
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		err := n1.n.AddVoter(n2.id, 10*time.Second)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("add %s: %v", n2.id, err)
		}
	}
	// Entries for the follower: Raft starts the pipeline when the follower has the log of the leader.
	// Under load (the full check) the leadership can move between the two nodes: apply on the current leader.
	for i := 0; i < 5; {
		leader := n1
		if n2.n.IsLeader() {
			leader = n2
		}
		_, err := leader.n.Apply(ctx, junk(100+i))
		switch {
		case err == nil:
			i++
		case errors.Is(err, ErrNotLeader) && ctx.Err() == nil:
			time.Sleep(200 * time.Millisecond)
		default:
			t.Fatalf("apply %d: %v", i, err)
		}
	}
	for n1.n.AppliedIndex() != n2.n.AppliedIndex() {
		if ctx.Err() != nil {
			t.Fatalf("the nodes are at %d and %d", n1.n.AppliedIndex(), n2.n.AppliedIndex())
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(time.Second) // the heartbeats and the commit timeout after the last entry
	if strings.Contains(log.String(), "pipelining replication") {
		t.Fatal("the leader replicates through the pipeline of hashicorp/raft")
	}
}
