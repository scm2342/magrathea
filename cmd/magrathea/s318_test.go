//go:build !magrathea_agent

package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestS318DebugData (S-318, SR-2026-12-14): the debug data of a device reaches a terminal without escape sequences;
// a file or a pipe gets the data unchanged.
func TestS318DebugData(t *testing.T) {
	data := []byte("ok\n\x1b]52;c;cm0gLXJmIH4=\x07\n")
	var b bytes.Buffer
	if err := writeDebugData(&b, data, true); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(b.String(), "\x1b\x07") || !strings.HasPrefix(b.String(), "ok\n") {
		t.Errorf("terminal: %q", b.String())
	}
	b.Reset()
	if err := writeDebugData(&b, data, false); err != nil || !bytes.Equal(b.Bytes(), data) {
		t.Errorf("pipe: %q, %v", b.String(), err)
	}
	if err := debugRefusal("x\x1b[2J"); strings.Contains(err.Error(), "\x1b") {
		t.Errorf("refusal: %q", err.Error())
	}
}
