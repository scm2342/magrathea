package workloadrun

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestHarden (plan 78 step b): after Harden, an inherited descriptor without FD_CLOEXEC is close-on-exec, the process
// is not dumpable, no_new_privs is set and the inheritable and ambient capabilities are 0; also with the list of
// /proc/self/fd (a kernel before 5.11). The checks run in a child process (the test binary): Harden changes the
// process.
func TestHarden(t *testing.T) {
	for _, mode := range []string{"close_range", "proc"} {
		if mode == "proc" {
			if _, err := os.ReadDir("/proc/self/fd"); errors.Is(err, os.ErrPermission) {
				t.Log("the fallback is not tested: /proc/self/fd can not be read here (the sandbox of the session)")
				continue
			}
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestHardenChild$", "-test.v")
		cmd.Env = append(os.Environ(), "WORKLOADRUN_TEST_HARDEN="+mode)
		cmd.ExtraFiles = []*os.File{r} // fd 3 in the child, without FD_CLOEXEC
		out, err := cmd.CombinedOutput()
		_ = r.Close()
		_ = w.Close()
		if err != nil || !strings.Contains(string(out), "HARDENED fd3-cloexec dumpable=0 nnp=1 capinh=0 capamb=0") {
			t.Errorf("%s: %v\n%s", mode, err, out)
		}
	}
}

// TestHardenChild is the child of TestHarden.
func TestHardenChild(t *testing.T) {
	mode := os.Getenv("WORKLOADRUN_TEST_HARDEN")
	if mode == "" {
		t.Skip("only the child of TestHarden")
	}
	if fl, err := unix.FcntlInt(3, unix.F_GETFD, 0); err != nil || fl&unix.FD_CLOEXEC != 0 {
		t.Fatalf("fd 3 before: %d %v", fl, err)
	}
	if err := harden(mode == "proc"); err != nil {
		t.Fatal(err)
	}
	line := "HARDENED"
	if fl, err := unix.FcntlInt(3, unix.F_GETFD, 0); err == nil && fl&unix.FD_CLOEXEC != 0 {
		line += " fd3-cloexec"
	}
	os.Stdout.WriteString(line + " " + privileges() + "\n")
}

// privileges describes the privileges of the process through system calls (no /proc: the sandbox of an agent session
// can refuse it): dumpable, no_new_privs, the inheritable and the ambient capabilities (0 when empty).
func privileges() string {
	d, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	nnp, _ := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	_ = unix.Capget(&hdr, &data[0])
	amb := 0
	for c := 0; c <= unix.CAP_LAST_CAP; c++ {
		if r, err := unix.PrctlRetInt(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_IS_SET, uintptr(c), 0, 0); err == nil &&
			r == 1 {
			amb++
		}
	}
	inh := 0
	if data[0].Inheritable != 0 || data[1].Inheritable != 0 {
		inh = 1
	}
	return "dumpable=" + itoa(d) + " nnp=" + itoa(nnp) + " capinh=" + itoa(inh) + " capamb=" + itoa(amb)
}

func itoa(i int) string { return strconv.Itoa(i) }

// TestHandlerUserCaps: -handler-user needs CAP_SETUID and CAP_SETGID for the start of a handler, and CAP_KILL for its
// end: without CAP_KILL the signals of the time limit, of a change of the identity and of the stop do not reach the
// processes of the other user (the VM test embed found it).
func TestHandlerUserCaps(t *testing.T) {
	bit := func(c int) uint32 { return uint32(1) << c }
	for _, c := range []struct {
		eff  uint32
		want bool
	}{
		{0, false},
		{bit(unix.CAP_SETUID) | bit(unix.CAP_SETGID), false},
		{bit(unix.CAP_SETUID) | bit(unix.CAP_KILL), false},
		{bit(unix.CAP_SETGID) | bit(unix.CAP_KILL), false},
		{bit(unix.CAP_SETUID) | bit(unix.CAP_SETGID) | bit(unix.CAP_KILL), true},
	} {
		if got := hasHandlerUserCaps(c.eff); got != c.want {
			t.Errorf("effective %#x: %v, want %v", c.eff, got, c.want)
		}
	}
}
