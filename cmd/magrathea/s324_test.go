package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestS324IdPTexts (S-324, SR-2026-12-14): the texts of the IdP (the link, the user code, the verification link)
// reach the terminal without control characters, and the CLI opens only a safe link in the browser.
func TestS324IdPTexts(t *testing.T) {
	var b bytes.Buffer
	showDeviceCode(&b, "ABCD\x1b[2K", "https://idp.example/\ndevice", "https://idp.example/?c=\x07")
	showLoginLink(&b, "Log in at the IdP in the browser:", "https://idp.example/\x1b]8;;evil\x07")
	if strings.ContainsAny(b.String(), "\x1b\x07") || strings.Contains(b.String(), "/\ndevice") {
		t.Errorf("the output has a control character: %q", b.String())
	}
	for _, u := range []string{"javascript:alert(1)", "file:///etc/passwd", "http://evil.example/", "https://u:p@x.example/"} {
		if err := openBrowser(u); err == nil {
			t.Errorf("openBrowser(%q): no error", u)
		}
	}
}
