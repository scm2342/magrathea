package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestPrintTOTP: in a terminal, the TOTP account also as a QR code; else only the link and the secret (scripts and
// the VM tests read them).
func TestPrintTOTP(t *testing.T) {
	uri := "otpauth://totp/Magrathea:alice?issuer=Magrathea&secret=ABCDEFGH"
	var tty, pipe bytes.Buffer
	printTOTP(&tty, uri, "ABCDEFGH", true)
	printTOTP(&pipe, uri, "ABCDEFGH", false)
	if !strings.Contains(tty.String(), "Scan this QR code") || !strings.Contains(tty.String(), "█") ||
		!strings.Contains(tty.String(), uri) {
		t.Errorf("terminal:\n%s", tty.String())
	}
	if strings.Contains(pipe.String(), "█") || !strings.Contains(pipe.String(), "secret: ABCDEFGH") {
		t.Errorf("pipe:\n%s", pipe.String())
	}
}
