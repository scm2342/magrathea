//go:build openbsd || freebsd

package main

import (
	"bytes"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestBSDService (plan 57 step c): `magrathea service` is the root supervisor on OpenBSD and FreeBSD, as on macOS: the
// agent as _magrathea, Nebula as root with the group _magrathea, the socket for the group wheel (a new file of the
// BSDs gets the group of its folder: the folder has the group wheel and the mode 0750). A child ends with the service
// on FreeBSD (the parent-death signal); OpenBSD has none (rc.d stops the service).
func TestBSDService(t *testing.T) {
	if os.Geteuid() != 0 {
		var out, errb bytes.Buffer
		if code := run([]string{"service"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "root is necessary") {
			t.Fatalf("not root: exit %d, %s", code, errb.String())
		}
	}
	if serviceUsers.agent != "_magrathea" || serviceUsers.group != "_magrathea" || serviceUsers.socketGroup != "wheel" ||
		serviceUsers.settingsGroup != "wheel" {
		t.Errorf("the users: %+v", serviceUsers)
	}
	wheel, err := user.LookupGroup("wheel")
	if err != nil {
		t.Fatal(err)
	}
	gid, mode, err := serviceSocketDir(12345)
	if err != nil || strconv.FormatUint(uint64(gid), 10) != wheel.Gid || mode != 0o750 {
		t.Errorf("the socket folder: %d %o %v", gid, mode, err)
	}
	if err := serviceHostCheck(); err != nil {
		t.Errorf("the host check: %v", err)
	}
	if a, n, err := serviceKeys(t.TempDir()); a != nil || n != nil || err != nil {
		t.Errorf("the keys: %v %v %v", a, n, err)
	}
	want := syscall.Signal(0)
	if runtime.GOOS == "freebsd" {
		want = syscall.SIGTERM
	}
	cred := &syscall.Credential{Uid: 1, Gid: 1}
	if a := serviceAttr(cred, capNetAdmin); a.Credential != cred || pdeathsig(a) != want {
		t.Errorf("a child: %+v", a)
	}
	h := &serviceHooks{self: "/usr/bin/true", args: []string{"hooks"}}
	if a := h.command().SysProcAttr; a != nil && (a.Credential != nil || pdeathsig(a) != want) {
		t.Errorf("the hooks child: %+v", a)
	}
}
