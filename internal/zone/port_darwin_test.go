//go:build darwin

package zone

import "testing"

// TestStubPortDarwin (plan 51, level B): the agent (_magrathea) can bind the port on one address only above 1023.
func TestStubPortDarwin(t *testing.T) {
	if StubPort < 1024 {
		t.Fatalf("StubPort %d: macOS refuses it to the agent", StubPort)
	}
}
