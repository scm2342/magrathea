// Package hostdns points the DNS of the host at the stub resolver of the agent (plans/21, question 86): on Linux the
// link DNS of systemd-resolved (internal/resolved), on macOS a file in /etc/resolver for the zone (plan 51 §2). The
// functions of the folder are portable, so that the tests of Linux cover them.
package hostdns

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/scm2342/magrathea/internal/zone"
)

// marker is the first line of each file of Magrathea: a file without it is not of Magrathea and stays.
const marker = "# Magrathea: the overlay DNS"

// ResolverDir is the folder of the resolvers for a domain on macOS (resolver(5)).
const ResolverDir = "/etc/resolver"

// resolverFile is the content of the file for the zone of f: the stub resolver on the overlay addresses, its port.
// The mode full has the same file: on macOS only the names of the zone go to the stub resolver (Check says it).
func resolverFile(f *zone.File) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s of the zone %s (magrathea nebula writes this file and removes it)\n", marker, f.Zone)
	for _, a := range f.Addresses {
		fmt.Fprintf(&b, "nameserver %s\n", a)
	}
	fmt.Fprintf(&b, "port %d\n", zone.StubPort)
	return b.Bytes()
}

// ours reports whether the file at path is a regular file of Magrathea (not a link, the marker in the first line).
func ours(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	fh, err := os.Open(path)
	if err != nil {
		return false
	}
	defer fh.Close()
	line, err := bufio.NewReader(fh).ReadString('\n')
	return (err == nil || len(line) > 0) && strings.HasPrefix(line, marker)
}

// Sync makes the folder dir agree with f: the file of the zone when f is active, and no other file of Magrathea. It
// does not change a file that is not of Magrathea (the admin of the Mac can have a resolver for the same domain).
// It reports whether it changed a file.
func Sync(dir string, f *zone.File) (bool, error) {
	want := ""
	if f.Active() {
		if !zone.ValidName(f.Zone) {
			return false, fmt.Errorf("hostdns: zone %q", f.Zone)
		}
		want = f.Zone
	}
	changed := false
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if e.Name() != want && ours(p) {
			if err := os.Remove(p); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	if want == "" {
		return changed, nil
	}
	p := filepath.Join(dir, want)
	content := resolverFile(f)
	if cur, err := os.ReadFile(p); err == nil && bytes.Equal(cur, content) && ours(p) {
		return changed, nil
	}
	if _, err := os.Lstat(p); err == nil && !ours(p) {
		return changed, fmt.Errorf("hostdns: %s exists and is not of Magrathea; remove it, or the names of %s do not "+
			"go to the overlay DNS", p, want)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return changed, err
	}
	tmp, err := os.CreateTemp(dir, ".magrathea-*")
	if err != nil {
		return changed, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return changed, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return changed, err
	}
	if err := tmp.Close(); err != nil {
		return changed, err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		return changed, err
	}
	return true, nil
}

// Clear removes all files of Magrathea from dir (Nebula stops: the overlay addresses do not answer).
func Clear(dir string) error {
	_, err := Sync(dir, &zone.File{Mode: zone.ModeOff})
	return err
}

// CheckDir reports whether dir has the file of the zone of f, and a detail for `magrathea status`.
func CheckDir(dir string, f *zone.File) (bool, string) {
	if !f.Active() {
		return false, "off"
	}
	p := filepath.Join(dir, f.Zone)
	cur, err := os.ReadFile(p)
	switch {
	case err != nil:
		return false, "no file " + p + " (see the log of magrathea nebula)"
	case !ours(p) || !bytes.Equal(cur, resolverFile(f)):
		return false, p + " is not the file of Magrathea for this zone (see the log of magrathea nebula)"
	}
	detail := "the names of " + f.Zone + " go to the stub resolver (" + p + ")"
	if f.Mode == zone.ModeFull {
		detail += "; the mode full is not available on macOS: the other names use the DNS of the system"
	}
	return true, detail
}
