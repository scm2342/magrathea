//go:build !magrathea_agent

package main

import (
	"flag"
	"testing"
)

// TestApprovalsSetFlags: admin approvals set takes the class first, then the flags (as the usage shows it).
func TestApprovalsSetFlags(t *testing.T) {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	adminApprovalsSet("approvals", "set")(fs, nil, cmdIO{})
	if err := fs.Parse([]string{"medium", "-approvers", "1", "-role", "owner"}); err != nil {
		t.Fatal(err)
	}
	class, err := nameThenFlags(fs)
	if err != nil || class != "medium" || fs.Lookup("approvers").Value.String() != "1" || fs.Lookup("role").Value.String() != "owner" {
		t.Fatalf("class %q, approvers %q, %v", class, fs.Lookup("approvers").Value, err)
	}
}
