package keystore

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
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
	fd := int(c.ExtraFiles[0].Fd())
	t.Setenv(KeysFDEnv, strconv.Itoa(fd))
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
	t.Setenv(KeysFDEnv, strconv.Itoa(int(c2.ExtraFiles[0].Fd())))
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
