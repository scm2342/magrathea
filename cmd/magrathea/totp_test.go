//go:build !magrathea_agent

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

// TestNewSecret: in a terminal, a new password two times; two different entries are refused. Without a terminal
// (automation), one line.
func TestNewSecret(t *testing.T) {
	tty := func(entries ...string) *prompter {
		p := newPrompter(strings.NewReader(""), &bytes.Buffer{})
		p.password = func() ([]byte, error) {
			e := entries[0]
			entries = entries[1:]
			return []byte(e), nil
		}
		return p
	}
	if s, err := newSecret(tty("a long password", "a long password"), "", "New password"); err != nil || s != "a long password" {
		t.Errorf("same: %q %v", s, err)
	}
	if _, err := newSecret(tty("a long password", "a long passwort"), "", "New password"); err == nil {
		t.Error("two different entries accepted")
	}
	if s, err := newSecret(newPrompter(strings.NewReader("from a pipe\n"), &bytes.Buffer{}), "", "New password"); err != nil ||
		s != "from a pipe" {
		t.Errorf("pipe: %q %v", s, err)
	}
}
