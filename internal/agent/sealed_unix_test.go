//go:build unix

package agent

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"testing"

	"github.com/scm2342/magrathea/internal/keystore"
)

// The key pipe of a supervisor (ExtraFiles) exists only on Unix: Windows has no inherited descriptors (plan 52 step a).

// TestKeysOfSupervisor (plan 51, ADR-0080): on macOS the root supervisor gives the two wrapping keys of the keychain
// through a pipe; the agent uses the encrypted keys and reports the protection "keychain".
func TestKeysOfSupervisor(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	s, n := wrapKeys()
	c := exec.Command("true")
	if err := keystore.PassKeys(c, append(append([]byte{}, s...), n...)); err != nil {
		t.Fatal(err)
	}
	t.Setenv(keystore.KeysFDEnv, strconv.Itoa(ownFD(t, c.ExtraFiles[0])))
	dir := t.TempDir()
	a := New(Options{Dir: dir})
	k, ok := a.opt.Keys.(SealedKeys)
	if !ok || !bytes.Equal(k.Signing, s) || !bytes.Equal(k.Nebula, n) {
		t.Fatalf("the keys: %T %v", a.opt.Keys, ok)
	}
	_ = os.WriteFile(filepath.Join(dir, ProtectionFile), []byte("keychain\n"), 0o644)
	if p := keyProtection(k, dir); p != "keychain" {
		t.Errorf("the protection %q", p)
	}
	// The read closed the descriptor; no other file of the test may own its number. Else the garbage collector
	// closes the number later, when another file has it (TestS264ForgetReleasesHost failed with "bad file
	// descriptor" in the check go-test).
	f, err := os.Create(filepath.Join(dir, "after"))
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.GC()
	if _, err := f.WriteString("x"); err != nil {
		t.Errorf("a new file after the read: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Errorf("a new file after the read: %v", err)
	}
}

// ownFD returns a copy of the descriptor of f for the reader of the environment variable, and closes f: the reader
// closes its descriptor, and two files must not own one number (else the garbage collector closes it a second time,
// when another file of the test has the number).
func ownFD(t *testing.T, f *os.File) int {
	t.Helper()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return fd
}
