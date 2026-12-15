//go:build darwin || openbsd || freebsd

package zone

import "testing"

// TestStubPortDarwin (plan 51, level B; plan 57): the agent (_magrathea) can bind the port on one address only above
// 1023 (macOS; OpenBSD and FreeBSD permit a port below 1024 only to root).
func TestStubPortDarwin(t *testing.T) {
	if StubPort < 1024 {
		t.Fatalf("StubPort %d: macOS refuses it to the agent", StubPort)
	}
}
