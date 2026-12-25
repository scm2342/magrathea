package gui

import (
	"net/url"
	"testing"
)

// TestDurationFieldsAcceptDays: each duration field of the GUI accepts days and the text form (doc/frontends.md),
// also the fields of Advanced.
func TestDurationFieldsAcceptDays(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	e.apply(e.req("POST", "/advanced/backup/policy", url.Values{"enabled": {"on"}, "interval": {"12 h"}, "max_age": {"1d1h"},
		"waiting": {"4d"}}, nil))
	if p := e.f.lastOp().GetSetBackupPolicy(); p.GetIntervalMs() != 12*3600_000 || p.GetMaxAgeMs() != 25*3600_000 ||
		p.GetWaitingMs() != 96*3600_000 {
		t.Fatalf("policy: %v", e.f.lastOp())
	}
}
