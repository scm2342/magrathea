package fsm

import (
	"errors"
	"testing"
)

// FuzzApply: an arbitrary entry never panics. It is applied, rejected, or stops the node only as an unknown
// command.
func FuzzApply(f *testing.F) {
	fx := newFixture(f)
	data, fp := fx.build()
	f.Add(data)
	f.Add([]byte{})
	f.Add([]byte{0x08, 0x01, 0x10, 0x01})
	m, _ := newFSM(f, fp)
	idx := uint64(0)
	f.Fuzz(func(t *testing.T, entry []byte) {
		idx++
		res, err := m.Apply(ctx, idx, 1, entry)
		if err != nil && !errors.Is(err, ErrUnknownCommand) {
			t.Fatalf("Apply: %v", err)
		}
		if err == nil && res.Skipped {
			t.Fatal("new index skipped")
		}
	})
}
