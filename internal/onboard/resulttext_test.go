package onboard

import (
	"strings"
	"testing"
)

// TestResultText (plan 67 B10, DOCS-FLOWS-10, DOCS-FLOWS-11): one sentence for each result, with "your admin" and
// "joined", the same for the guided join and the join with flags.
func TestResultText(t *testing.T) {
	for state, want := range map[string]string{
		"active":          "The device nas joined the network.",
		"quarantined":     "The device nas waits for your admin. Tell your admin the verification code 1234.",
		"auto-restricted": "until your admin approves it",
		"suspended":       "The device nas joined (state suspended).",
	} {
		got := ResultText(Result{Name: "nas", State: state, VerificationCode: "1234"})
		if !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", state, got, want)
		}
		if strings.Contains(got, "administrator") || strings.Contains(got, "enrolled") {
			t.Errorf("%s: %q", state, got)
		}
	}
}
