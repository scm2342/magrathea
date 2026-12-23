//go:build !magrathea_agent

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
)

// TestNextVersionKeepsSettings (S-115, SR-2026-12-04b): the next version of a document (admin document put -id) keeps
// the current values of the flags that the command line does not set: required, the target, the grace period, the
// validity, the type and the title.
func TestNextVersionKeepsSettings(t *testing.T) {
	cur := &apiv1.Document{Id: "doc_1", Type: "terms", Title: "Terms", Target: "group:staff", Required: true,
		GraceMs: 3 * 86400_000, AcceptValidMs: 365 * 86400_000}
	op := &raftv1.PutDocument{DocumentId: "doc_1", Type: "terms", Title: "", Text: "New rules.", Target: "network",
		GraceMs: 7 * 86400_000}
	mergeDocument(op, cur, map[string]bool{"id": true, "text-file": true})
	if !op.GetRequired() || op.GetTarget() != "group:staff" || op.GetGraceMs() != 3*86400_000 ||
		op.GetAcceptValidMs() != 365*86400_000 || op.GetTitle() != "Terms" || op.GetText() != "New rules." {
		t.Fatalf("the next version: %v", op)
	}
	op = &raftv1.PutDocument{DocumentId: "doc_1", Type: "terms", Title: "New", Text: "x", Target: "network"}
	mergeDocument(op, cur, map[string]bool{"id": true, "text-file": true, "title": true, "target": true, "required": true})
	if op.GetRequired() || op.GetTarget() != "network" || op.GetTitle() != "New" {
		t.Fatalf("the flags of the command line: %v", op)
	}
}

// TestConsentFlagsAfterDocument (S-121, SR-2026-12-04b): the usage shows `accept <document> -hash <h>`: the flags
// can follow the document. The test client fails at the socket (exit 1), not at the parse (exit 2).
func TestConsentFlagsAfterDocument(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"consent", "-dir", dir, "-socket", dir + "/none.sock", "accept", "doc_x", "-hash", "aa"},
		{"consent", "-dir", dir, "-socket", dir + "/none.sock", "show", "doc_x", "-no-pager"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code == 2 {
			t.Errorf("%v: the usage (%s)", args, errb.String())
		}
	}
}

// TestShowDocumentClean (S-122, SR-2026-12-04b): a node can give a text with its own matching hash; the CLI prints
// no terminal escape of it (the lines and the tabs stay).
func TestShowDocumentClean(t *testing.T) {
	var out bytes.Buffer
	d := &apiv1.Document{Title: "T\x1b]0;owned\a", Text: "line 1\n\tline 2 \x1b[2J\u202e", Version: 1, Hash: []byte{1}}
	if err := showDocument(cmdIO{stdout: &out}, d, true); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.ContainsAny(s, "\x1b\a\u202e") || !strings.Contains(s, "line 1\n") || !strings.Contains(s, "line 2") {
		t.Fatalf("the output: %q", s)
	}
}

// TestConsentSaveWithoutPEM (S-448): consent save refuses an answer of the agent without a certificate before it makes
// the file (as the TUI and the web GUI); a second try with the PEM then works.
func TestConsentSaveWithoutPEM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.crt")
	a := &localv1.CheckAttachmentResponse{SavePermitted: true, FileName: "ca.crt"}
	if _, err := saveAttachment(path, a); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("a save without the PEM: %v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a file without the PEM")
	}
	a.Pem = []byte("-----BEGIN CERTIFICATE-----\n")
	if got, err := saveAttachment(path, a); err != nil || got != path {
		t.Fatalf("the save with the PEM: %q %v", got, err)
	}
	if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, a.Pem) {
		t.Errorf("the file: %q %v", b, err)
	}
}

// TestNextVersionKeepsGrantLimits3 (plan 65 §5): the next version of a debug grant keeps the new limits and the end
// of the grant that the command line does not set; a new -valid gives a new end (from the publication).
func TestNextVersionKeepsGrantLimits3(t *testing.T) {
	g := &signv1.DebugGrant{NoSessionEnd: true, NoUserEnd: true, Scopes: []string{"state"}, EndMs: 1_900_000_000_000}
	cur := &apiv1.Document{Id: "doc_1", Type: "debug-grant", Title: "Help desk", Target: "network", Generator: 3,
		DebugGrant: g, Text: consent.DebugGrantTextVersion(g, 3)}
	op := &raftv1.PutDocument{DocumentId: "doc_1", Type: "debug-grant", DebugGrant: &signv1.DebugGrant{}}
	mergeDocument(op, cur, map[string]bool{"id": true, "scope": true})
	if l := op.GetDebugGrant(); !l.GetNoSessionEnd() || !l.GetNoUserEnd() || l.GetEndMs() != 1_900_000_000_000 {
		t.Fatalf("the next version: %v", l)
	}
	op = &raftv1.PutDocument{DocumentId: "doc_1", Type: "debug-grant", DebugGrant: &signv1.DebugGrant{},
		AcceptValidMs: 30 * 86400_000}
	mergeDocument(op, cur, map[string]bool{"id": true, "valid": true, "no-user-end": true})
	if l := op.GetDebugGrant(); l.GetEndMs() != 0 || l.GetNoUserEnd() || !l.GetNoSessionEnd() {
		t.Fatalf("a new -valid and -no-user-end=false: %v", l)
	}
}

// TestReportingFlags (plan 65 §3.3): the classes of -class, and the next version of a reporting grant keeps the
// settings and the own text that the command line does not set.
func TestReportingFlags(t *testing.T) {
	cs, err := admin.ParseReportingClasses("health, services:anonymous:30d,peers:7d")
	if err != nil || len(cs) != 3 || cs[1].GetLevel() != "anonymous" || cs[1].GetRetentionMs() != 30*86400_000 ||
		cs[2].GetRetentionMs() != 7*86400_000 || cs[0].GetName() != "health" {
		t.Fatalf("the classes: %v %v", cs, err)
	}
	if got := admin.ReportingClassesText(cs); got != "health,services:anonymous:30d,peers:7d" {
		t.Errorf("the text of the classes: %q", got)
	}
	for _, bad := range []string{"health:secret", "health:anonymous:30d:x"} {
		if _, err := admin.ParseReportingClasses(bad); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
	g, err := consent.NormalizeReporting(&signv1.ReportingGrant{Classes: cs[:2], Mcp: true, MinGroup: 10,
		EndMs: 1_900_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	cur := &apiv1.Document{Id: "doc_1", Type: consent.TypeReporting, Title: "Diagnosis", Target: "network",
		Generator: consent.ReportingGenerator, Reporting: g, Text: consent.ReportingGrantText("Our help desk.", g)}
	op := &raftv1.PutDocument{DocumentId: "doc_1", Type: consent.TypeReporting, Reporting: &signv1.ReportingGrant{
		Viewers: true}}
	mergeDocument(op, cur, map[string]bool{"id": true, "viewers": true})
	if l := op.GetReporting(); len(l.GetClasses()) != 2 || !l.GetMcp() || l.GetMinGroup() != 10 || !l.GetViewers() ||
		l.GetEndMs() != 1_900_000_000_000 || op.GetText() != "Our help desk." {
		t.Fatalf("the next version: %v %q", l, op.GetText())
	}
}

// TestConsentDebugGrantArgs (plan 65 §6): `magrathea consent accept <debug grant> -hash <h>` is `magrathea debug grant
// accept -hash <h>` (the device accepts the grant, not the user).
func TestConsentDebugGrantArgs(t *testing.T) {
	if got := strings.Join(debugGrantArgs("accept", "ab12", true), " "); got != "accept -hash ab12 -no-pager" {
		t.Fatalf("the arguments: %q", got)
	}
	if got := strings.Join(debugGrantArgs("show", "", false), " "); got != "show" {
		t.Fatalf("the arguments: %q", got)
	}
}

// TestConsentWithdrawText (S-494, SR-2026-12-23): the usage and the question of the withdrawal say that a required
// document restricts the devices at once.
func TestConsentWithdrawText(t *testing.T) {
	for _, s := range []string{consentUsage, withdrawQuestion} {
		if !strings.Contains(s, "restricts your devices at once") || strings.Contains(s, "next step") {
			t.Errorf("the withdrawal text: %s", s)
		}
	}
}
