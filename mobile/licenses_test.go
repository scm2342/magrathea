package mobile

import (
	"strings"
	"testing"
)

// TestLicenses: the Go core gives the notices of its modules to the app.
func TestLicenses(t *testing.T) {
	if s := Licenses(); !strings.Contains(s, "The Go standard library") || !strings.Contains(s, "github.com/slackhq/nebula") {
		t.Errorf("the licenses of the core: %.200q", s)
	}
}
