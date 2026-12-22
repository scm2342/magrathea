package devservice

import (
	"net"
	"os"
	"path/filepath"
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

// TestUnixDirs (plan 64 §4, as S-245): each directory of the path is owned by root or the owner and no group or other
// user can write it; no symbolic link, also not the socket.
func TestUnixDirs(t *testing.T) {
	top, err := os.MkdirTemp("", "u") // a short path: a unix socket path has at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(top) })
	me := uint32(os.Getuid())
	app := filepath.Join(top, "a")
	if err := os.Mkdir(app, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(app, "s")
	if err := checkUnixDirs(sock, me, top); err != nil {
		t.Fatalf("a good directory (no socket yet): %v", err)
	}
	if err := os.Chmod(top, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := checkUnixDirs(sock, me, top); err != nil {
		t.Fatalf("a good socket: %v", err)
	}
	if me != 0 {
		if err := checkUnixDirs(sock, me+1, top); err == nil || !strings.Contains(err.Error(), "not owned") {
			t.Errorf("a directory of another user: %v", err)
		}
	}
	if err := os.Chmod(app, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := checkUnixDirs(sock, me, top); err == nil || !strings.Contains(err.Error(), "can write") {
		t.Errorf("a directory that the group can write: %v", err)
	}
	_ = os.Chmod(app, 0o755)
	link := filepath.Join(top, "l")
	if err := os.Symlink(app, link); err != nil {
		t.Fatal(err)
	}
	if err := checkUnixDirs(filepath.Join(link, "s"), me, top); err == nil ||
		!strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("a linked directory: %v", err)
	}
	if err := os.Symlink(sock, filepath.Join(app, "other.sock")); err != nil {
		t.Fatal(err)
	}
	if err := checkUnixDirs(filepath.Join(app, "other.sock"), me, top); err == nil {
		t.Error("a linked socket")
	}
	if err := os.WriteFile(filepath.Join(app, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkUnixDirs(filepath.Join(app, "file"), me, top); err == nil {
		t.Error("a regular file")
	}
	// A directory that only the application and the supervisor can open: the agent can not see the socket, and the
	// supervisor checks it at each connect.
	if me != 0 {
		closed := filepath.Join(top, "c")
		if err := os.Mkdir(closed, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(closed, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(closed, 0o700) //nolint:errcheck // the cleanup removes it
		if err := checkUnixDirs(filepath.Join(closed, "s"), me, top); err != nil {
			t.Errorf("a socket that the caller can not see: %v", err)
		}
	}
}
