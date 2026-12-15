package nebularun

import (
	"errors"
	"slices"
	"testing"
)

// TestPFGroup (S-362, SR-2026-12-15b): magrathea nebula of OpenBSD and FreeBSD puts its device into the interface group
// of the pf rules; when it can not, it stops (fail closed: the rules of the group, also the base rules of the host
// admin, match no device then), and the supervisor starts it again.
func TestPFGroup(t *testing.T) {
	var got []string
	ok := func(args ...string) ([]byte, error) { got = args; return nil, nil }
	if err := pfGroup("tun0", ok); err != nil || !slices.Equal(got, []string{"ifconfig", "tun0", "group", "magrathea"}) {
		t.Errorf("tun0: %v %v", got, err)
	}
	if err := pfGroup("", ok); err != nil {
		t.Errorf("no device: %v", err)
	}
	fail := func(...string) ([]byte, error) {
		return []byte("ifconfig: SIOCAIFGROUP: Operation not permitted\n"), errors.New("exit status 1")
	}
	if err := pfGroup("tun0", fail); err == nil {
		t.Error("no error when ifconfig failed")
	}
}
