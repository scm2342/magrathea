package main

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestLaunchdPlist (plan 51 §2): the daemon runs the copy of the binary in the folder of root with `service`, at the
// boot and again after a stop; the plist is valid XML also with a special character in the path.
func TestLaunchdPlist(t *testing.T) {
	b := launchdPlistFile("/Library/Magrathea/bin")
	for _, want := range []string{"<string>org.magrathea.service</string>",
		"<string>/Library/Magrathea/bin/magrathea</string>\n\t\t<string>service</string>",
		"<key>RunAtLoad</key>\n\t<true/>", "<key>KeepAlive</key>\n\t<true/>", "<string>/var/log/magrathea.log</string>"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %q in\n%s", want, b)
		}
	}
	odd := launchdPlistFile("/opt/a&b<c")
	d := xml.NewDecoder(strings.NewReader(string(odd)))
	d.Strict, d.Entity = true, xml.HTMLEntity
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("not valid XML: %v\n%s", err, odd)
			}
			break
		}
	}
	if !strings.Contains(string(odd), "/opt/a&amp;b&lt;c/magrathea") {
		t.Errorf("not escaped:\n%s", odd)
	}
	// newsyslog: the log of the daemon, mode 0640, 5 old files, at 1000 KB, compressed.
	if r := string(darwinRotationFile()); !strings.Contains(r, "/var/log/magrathea.log\t640\t5\t1000\t*\tJ\n") {
		t.Errorf("rotation: %q", r)
	}
}

// TestTrayAgentPlist (plan 51): the LaunchAgent of the tray starts `magrathea tray` with the flags at the login, only
// in the desktop session; each argument is escaped.
func TestTrayAgentPlist(t *testing.T) {
	b := string(trayAgentPlist("/Library/Magrathea/bin/magrathea", []string{"-gui-mode", "a&b"}))
	for _, want := range []string{"<string>org.magrathea.tray</string>",
		"<string>/Library/Magrathea/bin/magrathea</string>\n\t\t<string>tray</string>\n\t\t<string>-gui-mode</string>\n\t\t<string>a&amp;b</string>",
		"<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>"} {
		if !strings.Contains(b, want) {
			t.Errorf("no %q in\n%s", want, b)
		}
	}
}

// TestDarwinUser: the ID of _magrathea is free for users and groups, from 300 to 499; dscl makes a user without a
// password, a shell or a home.
func TestDarwinUser(t *testing.T) {
	used := dsclIDs([]byte("_www 70\n_spotlight 89\nalice 501\n_x 300\n_y 301\n\n"))
	if len(used) != 5 {
		t.Fatalf("ids %v", used)
	}
	if id, err := freeSystemID(used); err != nil || id != 302 {
		t.Errorf("free id %d %v", id, err)
	}
	all := make([]int, 0, 200)
	for i := 300; i < 500; i++ {
		all = append(all, i)
	}
	if _, err := freeSystemID(all); err == nil {
		t.Error("no free id: no error")
	}
	cmds := dsclCreate(302)
	text := ""
	for _, c := range cmds {
		text += strings.Join(c, " ") + "\n"
	}
	for _, want := range []string{"/Users/_magrathea UniqueID 302", "/Groups/_magrathea PrimaryGroupID 302",
		"/Users/_magrathea Password *", "/Users/_magrathea UserShell /usr/bin/false", "/Users/_magrathea IsHidden 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

// fakeLaunchd is launchctl for restartDaemon: after bootout, the job stays loaded for `lingers` more queries (launchd
// stops the supervisor and its children first); bootstrap of a loaded job fails as on macOS ("Bootstrap failed: 5").
type fakeLaunchd struct {
	loaded  bool
	lingers int
	calls   []string
}

func (f *fakeLaunchd) run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(append([]string{name}, args...), " "))
	switch args[0] {
	case "bootout":
		if !f.loaded {
			return nil, errors.New("not loaded")
		}
		f.lingers--
		if f.lingers < 0 {
			f.loaded = false
		}
		return nil, nil
	case "print":
		if !f.loaded {
			return nil, errors.New("could not find service")
		}
		f.lingers--
		if f.lingers < 0 {
			f.loaded = false
		}
		return []byte("state = running"), nil
	case "bootstrap":
		if f.loaded {
			return nil, errors.New("Bootstrap failed: 5: Input/output error")
		}
		f.loaded = true
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected %v", args)
}

// TestRestartDaemon (plan 51, level C): a second `magrathea install` (an update) waits until launchd removed the old
// job, then loads the new one; the first installation loads it directly.
func TestRestartDaemon(t *testing.T) {
	for _, f := range []*fakeLaunchd{{loaded: true, lingers: 2}, {loaded: false}} {
		if err := restartDaemon(f.run, func(time.Duration) {}); err != nil {
			t.Fatalf("restartDaemon: %v (the calls: %q)", err, f.calls)
		}
		if !f.loaded {
			t.Errorf("the job is not loaded (the calls: %q)", f.calls)
		}
	}
	stuck := &fakeLaunchd{loaded: true, lingers: 1 << 30}
	if err := restartDaemon(stuck.run, func(time.Duration) {}); err == nil {
		t.Error("no error while the old job stays loaded")
	}
}
