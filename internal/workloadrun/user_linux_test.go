package workloadrun

import (
	"os"
	"os/user"
	"slices"
	"syscall"
	"testing"
)

// TestSysProcAttr (plan 78 §4.5, §4.9): each handler has its own process group and Pdeathsig SIGKILL; with a user,
// the credential has the user, the group and the supplementary groups.
func TestSysProcAttr(t *testing.T) {
	a := sysProcAttr(nil)
	if !a.Setpgid || a.Pdeathsig != syscall.SIGKILL || a.Credential != nil {
		t.Errorf("without a user: %+v", a)
	}
	a = sysProcAttr(&User{UID: 1001, GID: 1002, Groups: []uint32{1002, 50}})
	if c := a.Credential; c == nil || c.Uid != 1001 || c.Gid != 1002 || !slices.Equal(c.Groups, []uint32{1002, 50}) ||
		c.NoSetGroups || !a.Setpgid {
		t.Errorf("with a user: %+v %+v", a, a.Credential)
	}
}

// TestLookupUser: the user of the process by its name and by its user ID.
func TestLookupUser(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	for _, name := range []string{cur.Username, cur.Uid} {
		u, err := LookupUser(name)
		if err != nil || int(u.UID) != os.Getuid() || len(u.Groups) == 0 || u.Groups[0] != u.GID {
			t.Errorf("%s: %+v %v", name, u, err)
		}
	}
	if _, err := LookupUser("no-such-user-of-magrathea"); err == nil {
		t.Error("an unknown user")
	}
}
