package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// folderSDDL is the owner and the DACL of a folder, as SDDL.
func folderSDDL(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return protectedSDDL(sd.String())
}

// protectedSDDL removes the flag AI (auto-inherited) of a protected DACL: Windows sets it or not, by the API.
func protectedSDDL(s string) string { return strings.Replace(s, "D:PAI(", "D:P(", 1) }

// TestSecureFolder (plan 52 §4): a new folder gets the descriptor at once; a folder that exists gets it again; a link
// (a junction) and a file are refused. Level A runs as an elevated administrator (the owner Administrators).
func TestSecureFolder(t *testing.T) {
	const agent = "S-1-5-80-1"
	base := filepath.Join(t.TempDir(), "Magrathea")
	f := winFolder{base, winSDDL([2]string{agent, winRX})}
	if err := secureFolder(f); err != nil {
		t.Fatal(err)
	}
	want := "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;S-1-5-80-1)"
	if got := folderSDDL(t, base); got != want {
		t.Errorf("a new folder: %s, want %s", got, want)
	}
	// A folder with other rights (inherited from the temporary folder) gets the descriptor.
	sub := winFolder{filepath.Join(base, "state"), winSDDL([2]string{agent, "FA"})}
	if err := os.Mkdir(sub.path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := secureFolder(sub); err != nil {
		t.Fatal(err)
	}
	if got := folderSDDL(t, sub.path); got != protectedSDDL(sub.sddl) {
		t.Errorf("a folder that exists: %s, want %s", got, sub.sddl)
	}
	// Again: no change, no error.
	if err := secureFolder(f); err != nil {
		t.Fatal(err)
	}
	// A junction to another folder is refused; the target keeps its rights.
	target := t.TempDir()
	before := folderSDDL(t, target)
	link := filepath.Join(t.TempDir(), "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if err := secureFolder(winFolder{link, f.sddl}); err == nil || !strings.Contains(err.Error(), "reparse point") {
		t.Errorf("a junction: %v", err)
	}
	if after := folderSDDL(t, target); after != before {
		t.Errorf("the target of the junction changed: %s, was %s", after, before)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := secureFolder(winFolder{file, f.sddl}); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Errorf("a file: %v", err)
	}
}

// TestWinFolderOwner: only SYSTEM, Administrators and TrustedInstaller may own a folder of Magrathea that exists.
func TestWinFolderOwner(t *testing.T) {
	for sid, want := range map[string]bool{"S-1-5-18": true, "S-1-5-32-544": true, sidTrustedInstaller: true,
		"S-1-5-21-1-2-3-1001": false, "S-1-5-32-545": false, "S-1-1-0": false} {
		if got := winFolderOwner(sid); got != want {
			t.Errorf("%s: %v", sid, got)
		}
	}
}

// TestScmExitCode: an end without a stop of the SCM is a failure (the recovery actions start the service again).
func TestScmExitCode(t *testing.T) {
	for _, c := range []struct {
		code     int
		stopping bool
		want     int
	}{{0, true, 0}, {0, false, 1}, {1, true, 1}, {2, false, 2}} {
		if got := scmExitCode(c.code, c.stopping); got != c.want {
			t.Errorf("scmExitCode(%d, %v) = %d, want %d", c.code, c.stopping, got, c.want)
		}
	}
}
