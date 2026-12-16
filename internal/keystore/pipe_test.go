//go:build unix

// The key pipe (ExtraFiles) exists only on Unix (plan 52 step a).

package keystore

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
)

// TestKeysThroughPipe (plan 51, ADR-0080): the root supervisor of macOS gives the wrapping keys to a child through an
// inherited pipe (no file on the disk); the child reads them once, and the variable goes from its environment.
func TestKeysThroughPipe(t *testing.T) {
	keys := bytes.Repeat([]byte{7}, 64)
	c := exec.Command("true")
	if err := PassKeys(c, keys); err != nil {
		t.Fatal(err)
	}
	if len(c.ExtraFiles) != 1 || !containsEnv(c.Env, KeysFDEnv+"=3") {
		t.Fatalf("the command: %v %v", c.ExtraFiles, c.Env)
	}
	// The child side: the same process reads the pipe as descriptor N.
	t.Setenv(KeysFDEnv, strconv.Itoa(ownFD(t, c.ExtraFiles[0])))
	got, err := ReadPassedKeys(64)
	if err != nil || !bytes.Equal(got, keys) {
		t.Fatalf("read: %v %v", got, err)
	}
	if _, ok := os.LookupEnv(KeysFDEnv); ok {
		t.Error("the variable stays in the environment")
	}
	if got, err := ReadPassedKeys(64); err != nil || got != nil {
		t.Errorf("without the variable: %v %v", got, err)
	}
	// Too few bytes: an error, not a short key.
	c2 := exec.Command("true")
	if err := PassKeys(c2, keys[:10]); err != nil {
		t.Fatal(err)
	}
	t.Setenv(KeysFDEnv, strconv.Itoa(ownFD(t, c2.ExtraFiles[0])))
	if _, err := ReadPassedKeys(64); err == nil {
		t.Error("10 bytes accepted for 64")
	}
}

func containsEnv(env []string, kv string) bool {
	for _, e := range env {
		if e == kv {
			return true
		}
	}
	return false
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
