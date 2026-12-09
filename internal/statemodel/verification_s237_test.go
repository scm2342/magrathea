package statemodel

import "testing"

// TestNormalCode (S-237, SR-2026-12-09b): the code that a person typed in another form is the code of the device.
func TestNormalCode(t *testing.T) {
	for in, want := range map[string]string{"7k3m-q2xa": "7K3M-Q2XA", "7K3MQ2XA": "7K3M-Q2XA", " 7k3m q2xa ": "7K3M-Q2XA",
		"abc-def": "ABC-DEF", "O1L-ILO": "011-110", "12345": "12345", "": ""} {
		if got := NormalCode(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
