//go:build !magrathea_agent

package main

import (
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestServiceText (S-37, SR-2026-12-02): the status says the scopes and the end of the consent for the sessions of an
// admin, and a consent of an earlier release (all scopes, no end) with the hint to set it again.
func TestServiceText(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	for _, c := range []struct {
		st   *localv1.GetDebugResponse
		want string
	}{
		{&localv1.GetDebugResponse{Service: true}, "a consent of an earlier release"},
		{&localv1.GetDebugResponse{Service: true, ServiceScopes: []string{"state"}}, "scopes state, no end"},
		{&localv1.GetDebugResponse{Service: true, ServiceScopes: []string{"logs", "state"},
			ServiceUntilMs: now.Add(time.Hour).UnixMilli()}, "scopes logs, state, until"},
		{&localv1.GetDebugResponse{Service: true, ServiceScopes: []string{"state"},
			ServiceUntilMs: now.Add(-time.Hour).UnixMilli()}, "the consent ended"},
	} {
		if got := serviceText(c.st, now); !strings.Contains(got, c.want) {
			t.Errorf("%v: %q, want %q", c.st, got, c.want)
		}
	}
}
