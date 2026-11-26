package qrtext

import (
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/credential"
)

// TestTOTPSize: the QR code of a TOTP account fits into a small terminal (credential setup).
func TestTOTPSize(t *testing.T) {
	uri := credential.TOTPURI(make([]byte, 20), "Magrathea", "a-long-login-name")
	lines, err := Lines(uri)
	if err != nil {
		t.Fatal(err)
	}
	w := len([]rune(lines[0]))
	t.Logf("QR code of %d characters: %d columns, %d lines", len(uri), w, len(lines))
	if w > 60 || len(lines) > 30 {
		t.Errorf("QR code %d columns, %d lines", w, len(lines))
	}
	for _, l := range lines {
		if len([]rune(l)) != w || strings.ContainsAny(l, "\t\n") {
			t.Fatalf("line of another width: %q", l)
		}
	}
}
