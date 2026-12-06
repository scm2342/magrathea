package polkit

import (
	"errors"
	"os"
	"runtime"
	"testing"
)

func TestParseStat(t *testing.T) {
	// The name of the command has a space and a ')' (field 2); field 22 is 4711.
	s := "1234 (my) prog) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 4711 1000 50 18446744073709551615"
	if v, err := parseStat(s); err != nil || v != 4711 {
		t.Fatalf("%d %v", v, err)
	}
	if _, err := parseStat("1234 (x) S 1"); err == nil {
		t.Error("too few fields accepted")
	}
	if u, err := parseStatusUID("Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t100\n"); err != nil || u != 1000 {
		t.Fatalf("%d %v", u, err)
	}
}

// TestProcStartTime: the own process has a start time and its own UID.
func TestProcStartTime(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("polkit and /proc: only Linux")
	}
	start, uid, err := ProcStartTime(uint32(os.Getpid()))
	if errors.Is(err, os.ErrPermission) {
		t.Skip("/proc of this process is not readable here (a sandbox); the check go-test runs it")
	}
	if err != nil || start == 0 || uid != uint32(os.Getuid()) {
		t.Fatalf("%d %d %v", start, uid, err)
	}
}
