package userdocs

import (
	"strings"
	"testing"
)

// TestIdentityTableBeforeConnection (S-526, SR-2026-12-25): the host of a service with the identity of the caller (or
// its Kubernetes cluster) has the table of all admitted users before a connection; the pages for users say so, not
// only "at each connection".
func TestIdentityTableBeforeConnection(t *testing.T) {
	for _, p := range []string{"doc/user/security.md", "doc/privacy.md"} {
		page, err := Read(p)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(strings.Fields(page), " "), "also before a connection") {
			t.Errorf("%s does not say that the host of a service with the identity has the table before a connection", p)
		}
	}
}
