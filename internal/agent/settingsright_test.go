package agent

import (
	"context"
	"os"
	"os/user"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestSettingsNeedTheirRight (F26 of the security review of 0.11.0): the members of the socket group can sign, but
// the settings of the host (overrides, the advanced mode, the exit node) need root, the user of the agent, or the
// settings group.
func TestSettingsNeedTheirRight(t *testing.T) {
	unixOnly(t)
	a := New(Options{Dir: t.TempDir(), SettingsGroup: "magrathea-settings-none"})
	l := &localService{a}
	uid := os.Getuid()
	a.own = unixUser(uint32(uid + 1)) // the agent runs as another user (magrathea)
	ctx := withPeer(context.Background(), "someone", unixUser(uint32(uid)))
	if _, err := l.SetOverride(ctx, connect.NewRequest(&localv1.SetOverrideRequest{Key: "dns.mode", Value: "off"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("SetOverride by a member of the socket group: %v", err)
	}
	if _, err := l.SetAdvanced(ctx, connect.NewRequest(&localv1.SetAdvancedRequest{On: true, Confirmed: true})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("SetAdvanced: %v", err)
	}
	if _, err := l.SetExit(ctx, connect.NewRequest(&localv1.SetExitRequest{Selection: "off"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("SetExit: %v", err)
	}
	for _, ok := range []struct {
		name string
		uid  uint32
		edit func()
	}{
		{"root", 0, func() {}},
		{"the user of the agent", uint32(uid), func() { a.own = unixUser(uint32(uid)) }},
	} {
		ok.edit()
		if err := a.settingsCaller(withPeer(context.Background(), ok.name, unixUser(ok.uid))); err != nil {
			t.Errorf("%s: %v", ok.name, err)
		}
	}
	a.own = unixUser(uint32(uid + 1))
	if g, err := user.LookupGroupId(strconv.Itoa(os.Getgid())); err == nil {
		a.opt.SettingsGroup = g.Name
		if err := a.settingsCaller(withPeer(context.Background(), "member", unixUser(uint32(uid)))); err != nil {
			t.Errorf("a member of the settings group %s: %v", g.Name, err)
		}
	} else {
		t.Logf("no group entry for gid %d: the member case is not tested here (%v)", os.Getgid(), err)
	}
}
