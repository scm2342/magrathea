//go:build unix

package devservice

import (
	"strings"
	"testing"
)

// TestUnixBackend (plan 64 §4): the stored form unix:<uid>:<path>; the paths that the unit can not see, relative or
// unclean paths and the form of the host without the owner are refused.
func TestUnixBackend(t *testing.T) {
	u, err := ParseUnixBackend("unix:1000:/run/app/magrathea.sock")
	if err != nil || u.Owner != 1000 || u.Path != "/run/app/magrathea.sock" ||
		u.String() != "unix:1000:/run/app/magrathea.sock" {
		t.Fatalf("parse: %+v, %v", u, err)
	}
	if err := CheckBackend(u.String()); err != nil {
		t.Errorf("CheckBackend of the stored form: %v", err)
	}
	for _, bad := range []string{"unix:/run/app/x.sock", "unix:x:/run/a.sock", "unix:01:/run/a.sock",
		"unix:0:run/a.sock", "unix:0:/run/../etc/a.sock", "unix:0:/" + strings.Repeat("a", 120), "unix:0:/run/a\nb"} {
		if err := CheckBackend(bad); err == nil {
			t.Errorf("CheckBackend(%q): no error", bad)
		}
	}
	for _, hidden := range []string{"/home/anna/a.sock", "/tmp/a.sock", "/run/user/1000/a.sock", "/var/tmp/a.sock",
		"/root/a.sock", "/home"} {
		if err := CheckUnixPath(hidden); err == nil {
			t.Errorf("CheckUnixPath(%q): no error", hidden)
		}
		if err := CheckUnixDirs(hidden, 0); err == nil {
			t.Errorf("CheckUnixDirs(%q): no error", hidden)
		}
	}
	if p, ok := HostUnixPath("unix:/run/app/x.sock"); !ok || p != "/run/app/x.sock" {
		t.Errorf("HostUnixPath: %q %v", p, ok)
	}
	if _, ok := HostUnixPath("127.0.0.1:80"); ok {
		t.Error("HostUnixPath of a TCP backend")
	}
}
