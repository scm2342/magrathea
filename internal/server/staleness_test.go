package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
)

// TestClockBack (S-591): a node whose clock went back before the last confirmation of its state is stale: it can not
// know how old its state is. A small step back (the time server, two reads of the clock) is not.
func TestClockBack(t *testing.T) {
	e := newEnv(t, 0)
	now := time.Now()
	fresh := now
	e.srv.cfg.Now = func() time.Time { return now }
	e.srv.cfg.Fresh = func() time.Time { return fresh }
	e.srv.cfg.Recheck = nil
	budget := 24 * time.Hour
	for _, c := range []struct {
		name  string
		fresh time.Time
		stale bool
	}{
		{"confirmed now", now, false},
		{"confirmed one hour ago", now.Add(-time.Hour), false},
		{"confirmed before the limit", now.Add(-25 * time.Hour), true},
		{"a clock one second back", now.Add(time.Second), false},
		{"a clock one hour back", now.Add(time.Hour), true},
		{"a clock one year back", now.Add(365 * 24 * time.Hour), true},
	} {
		fresh = c.fresh
		err := e.srv.checkStaleness(context.Background(), budget)
		if (err != nil) != c.stale || (err != nil && connect.CodeOf(err) != connect.CodeUnavailable) {
			t.Errorf("%s: %v, want stale: %v", c.name, err, c.stale)
		}
	}
	// The node asks the leader again: a confirmation with the new clock ends it.
	e.srv.cfg.Recheck = func() bool { return true }
	if err := e.srv.checkStaleness(context.Background(), budget); err != nil {
		t.Errorf("after a new confirmation: %v", err)
	}
}
