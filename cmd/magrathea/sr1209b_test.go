//go:build !magrathea_agent

// The tests of the CLI fixes of the security round SR-2026-12-09b.

package main

import (
	"bytes"
	"flag"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// TestWriteBackupKeys (S-233, SR-2026-12-09b): consent backup-key show writes no control characters of a node: the
// recipient is cleaned, and a challenge that is not an age armor is not printed.
func TestWriteBackupKeys(t *testing.T) {
	armor := "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3YxCg==\n-----END AGE ENCRYPTED FILE-----\n"
	var b bytes.Buffer
	writeBackupKeys(&b, []*apiv1.BackupKeyState{
		{Recipient: "age1abc\x1b]0;owned\x07", Holder: "bob", Challenge: []byte(armor)},
		{Recipient: "age1def", Holder: "carol", Challenge: []byte("\x1b[2Jclear the screen")},
	})
	out := b.String()
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("control characters: %q", out)
	}
	if !strings.Contains(out, "YWdlLWVuY3J5cHRpb24ub3JnL3YxCg==") || !strings.Contains(out, "not an age armor") {
		t.Errorf("the output: %q", out)
	}
}

// TestDocumentNeedsText (S-236, SR-2026-12-09b): Magrathea writes the text of the access review: document put needs no
// -text-file for it; a document of the admin needs it.
func TestDocumentNeedsText(t *testing.T) {
	for typ, want := range map[string]bool{"access-review": false, "privacy": false, "carrier": false,
		"debug-grant": false, "terms": true, "role": true, "break-glass": true, "device-approval": true, "backup-key": true} {
		if got := documentNeedsText(typ); got != want {
			t.Errorf("%s: %v, want %v", typ, got, want)
		}
	}
}

// TestDocumentPutUsage (S-238, SR-2026-12-09b): the usage of document put names each type of document and the target
// of the attestation of a role.
func TestDocumentPutUsage(t *testing.T) {
	fs := flag.NewFlagSet("put", flag.ContinueOnError)
	adminDocumentPut("document", "put")(fs, nil, cmdIO{})
	for _, typ := range []string{consent.TypeTerms, consent.TypeAnnouncement, consent.TypeGuest, consent.TypePrivacy,
		consent.TypeExitNotice, consent.TypeDebugGrant, consent.TypeCarrier, consent.TypeLockedSettings, consent.TypeRole,
		consent.TypeAccessReview, consent.TypeBreakGlass, consent.TypeDeviceApproval, consent.TypeBackupKey} {
		if !strings.Contains(fs.Lookup("type").Usage, typ) {
			t.Errorf("-type does not name %s", typ)
		}
	}
	if !strings.Contains(fs.Lookup("target").Usage, "role:<role>") {
		t.Error("-target does not name role:<role>")
	}
}
