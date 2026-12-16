//go:build unix

package nebularun

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"

	"github.com/scm2342/magrathea/internal/keystore"
)

// The key pipe of a supervisor (ExtraFiles) exists only on Unix: Windows has no inherited descriptors (plan 52 step a).

// TestNebulaWrapOfSupervisor (plan 51, ADR-0080): on macOS the root supervisor gives nebula-key through a pipe; Nebula
// reads it once at the start (a reload uses the key in memory).
func TestNebulaWrapOfSupervisor(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	wrap := bytes.Repeat([]byte{9}, 32)
	c := exec.Command("true")
	if err := keystore.PassKeys(c, wrap); err != nil {
		t.Fatal(err)
	}
	t.Setenv(keystore.KeysFDEnv, strconv.Itoa(ownFD(t, c.ExtraFiles[0])))
	got, err := nebulaWrap()
	if err != nil || !bytes.Equal(got, wrap) {
		t.Fatalf("the key of the pipe: %v %v", got, err)
	}
	if got, err := nebulaWrap(); err != nil || got != nil {
		t.Errorf("a second read: %v %v", got, err)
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
