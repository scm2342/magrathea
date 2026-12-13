package tui

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestFrontendsTableViews (E-06, SR-2026-12-13): each place of the TUI that the table of the frontends
// (cmd/magrathea/frontends.txt, plan 55 §2) names exists: the command palette, a view of the tab bar, or one of the
// other places.
func TestFrontendsTableViews(t *testing.T) {
	other := []string{"Header bar", "Onboarding wizard before the main screen"}
	f, err := os.Open("../../cmd/magrathea/frontends.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if len(cols) != 4 || strings.HasPrefix(cols[0], "#") {
			continue
		}
		n++
		v := strings.TrimSpace(cols[2])
		if strings.HasPrefix(v, "no: ") || strings.HasPrefix(v, "partial: ") || v == "gap" ||
			strings.HasPrefix(v, "Commands (:)") {
			continue
		}
		name, _, _ := strings.Cut(v, ":")
		name, _, _ = strings.Cut(name, " (")
		name = strings.TrimSuffix(strings.TrimSpace(name), " tab")
		if !slices.Contains(tabNames[:], name) && !slices.Contains(other, name) {
			t.Errorf("%s: the TUI has no view %q (%q)", cols[0], name, v)
		}
	}
	if sc.Err() != nil || n == 0 {
		t.Fatalf("frontends.txt: %v, %d lines", sc.Err(), n)
	}
}
