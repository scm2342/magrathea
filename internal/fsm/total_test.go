package fsm

import (
	"context"
	"errors"
	"fmt"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestTotalStateMachine (F15 of the security review of 0.11.0): an entry that only its content makes invalid is a
// rejection on each node, never a halt of the state machine (a halt stops every node at the committed entry, also
// after a restart).
func TestTotalStateMachine(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bad := func(op *raftv1.Operation) []byte {
		// The placeholder effects: Preview refuses these operations too; the FSM must decide at apply time.
		return n.changeSetV2(n.owner, []*raftv1.Operation{op}, v2{stepUp: true, effects: make([]byte, 32)})
	}

	// Two bytes: field 1 (an operation of release 0.6) with the wrong wire type: protobuf keeps it as an unknown
	// field, the gate sees operation 1, and the operation has no content.
	wrongType := &raftv1.Operation{}
	wrongType.ProtoReflect().SetUnknown([]byte{0x08, 0x01})
	if res := n.apply(bad(wrongType)); !res.Rejected() {
		t.Error("an operation with the wrong wire type was applied")
	} else {
		t.Logf("wrong wire type: %s", res.Reason)
	}

	// An integer that SQLite can not store (uint64 with the high bit).
	huge := &raftv1.Operation{Op: &raftv1.Operation_ContinueRollout{ContinueRollout: &raftv1.ContinueRollout{StartIndex: 1 << 63}}}
	if res := n.apply(bad(huge)); !res.Rejected() {
		t.Error("an oversized integer was applied")
	} else {
		t.Logf("oversized integer: %s", res.Reason)
	}

	// The node goes on.
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("ops")), v2{stepUp: true})))
}

func TestHaltsAndPanics(t *testing.T) {
	err := runHandler(ctx, func(context.Context, *apply) error { panic("index out of range") }, &apply{})
	if err == nil || halts(err) {
		t.Fatalf("a panic of a handler: %v (halts %v)", err, halts(err))
	}
	for e, want := range map[error]bool{
		fmt.Errorf("x: %w", ErrUnknownCommand):        true,
		context.Canceled:                              true,
		fmt.Errorf("q: %w", context.DeadlineExceeded): true,
		errors.New("sql: converting argument"):        false,
		reject("a rejection"):                         false,
	} {
		if halts(e) != want {
			t.Errorf("halts(%v) = %v", e, !want)
		}
	}
}
