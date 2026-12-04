//go:build !magrathea_agent

package main

import (
	"bytes"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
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
