package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestWinStateFolders: the folders of Windows (plan 52 §4): a protected DACL with the owner Administrators; the agent
// writes only its state and its log folder; no entry for the users.
func TestWinStateFolders(t *testing.T) {
	const agent = "S-1-5-80-1"
	base := filepath.Join("P", "Magrathea")
	want := map[string]string{
		base:                                "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;S-1-5-80-1)",
		filepath.Join(base, "state"):        "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-80-1)",
		filepath.Join(base, "run"):          "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;S-1-5-80-1)",
		filepath.Join(base, "log"):          "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;S-1-5-80-1)",
		filepath.Join(base, "log", "agent"): "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-80-1)",
	}
	got := winStateFolders(base, agent)
	if len(got) != len(want) || got[0].path != base {
		t.Fatalf("folders %v: the base first, %d folders", got, len(want))
	}
	for _, f := range got {
		if want[f.path] != f.sddl {
			t.Errorf("%s: %s, want %s", f.path, f.sddl, want[f.path])
		}
		for _, users := range []string{";BU)", ";AU)", ";WD)", ";IU)"} {
			if strings.Contains(f.sddl, users) {
				t.Errorf("%s: the users have rights: %s", f.path, f.sddl)
			}
		}
	}
	b := winBinFolder("bin", agent)
	if b.sddl != "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;AU)(A;OICI;0x1200a9;;;S-1-5-80-1)" {
		t.Errorf("the folder of the binary: %s", b.sddl)
	}
}
