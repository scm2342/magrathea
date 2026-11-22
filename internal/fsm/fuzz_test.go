package fsm

import (
	"errors"
	"testing"
)

// FuzzApply: an arbitrary entry on an initialized network never panics. It is applied, rejected, or stops the
// node only as an unknown command.
func FuzzApply(f *testing.F) {
	n := newNet(f)
	f.Add(n.enroll("token value", "laptop", nil))
	f.Add([]byte{})
	f.Add([]byte{0x08, 0x01, 0x10, 0x07})
	f.Fuzz(func(t *testing.T, entry []byte) {
		n.index++
		res, err := n.m.Apply(ctx, n.index, 1, entry)
		if err != nil && !errors.Is(err, ErrUnknownCommand) {
			t.Fatalf("Apply: %v", err)
		}
		if err == nil && res.Skipped {
			t.Fatal("new index skipped")
		}
	})
}
