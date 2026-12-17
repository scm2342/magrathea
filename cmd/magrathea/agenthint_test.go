package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAgentSocketHintPlatform (S-397): the messages of a failed connection to the agent socket take the text of the
// platform (hint.AgentUsers): Windows has no group of the agent, macOS and the BSDs have other groups.
func TestAgentSocketHintPlatform(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "are you in its group") {
			t.Errorf("%s: the message names a group; use hint.AgentUsers", f)
		}
	}
}
