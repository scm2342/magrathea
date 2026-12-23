package mcp

import (
	"os"
	"strings"
	"testing"
)

// TestToolsInDocs (S-511, SR-2026-12-23): doc/admin/mcp.md names each tool of the server.
func TestToolsInDocs(t *testing.T) {
	page, err := os.ReadFile("../../doc/admin/mcp.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range toolNames(t, connect2(t, &fake{}, Options{})) {
		if !strings.Contains(string(page), "`"+name+"`") {
			t.Errorf("doc/admin/mcp.md does not name the tool %s", name)
		}
	}
}
