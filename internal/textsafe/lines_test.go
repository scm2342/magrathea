package textsafe

import "testing"

func TestCleanLines(t *testing.T) {
	got := CleanLines("a\x1b[2J\nb\r\n")
	if got != `a\x1b[2J`+"\n"+`b\x0d`+"\n" {
		t.Errorf("CleanLines: %q", got)
	}
}
