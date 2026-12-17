package privfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestRestrictDACL (S-386): after Restrict a file in a folder that the users can read has a protected DACL with only
// the user, SYSTEM and the Administrators (Go sets no ACL for the mode 0600 on Windows).
func TestRestrictDACL(t *testing.T) {
	dir, err := os.MkdirTemp(`C:\`, "magrathea-privfile-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "secret")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Restrict(file); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "D:P") || !strings.Contains(s, u.User.Sid.String()) {
		t.Errorf("the DACL: %s", s)
	}
	for _, other := range []string{";BU)", ";AU)", ";WD)", ";IU)"} {
		if strings.Contains(s, other) {
			t.Errorf("the DACL has %s: %s", other, s)
		}
	}
}
