package hostdns

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/testplatform"
	"github.com/scm2342/magrathea/internal/zone"
)

func split(z string, addrs ...string) *zone.File {
	return &zone.File{Mode: zone.ModeSplit, Zone: z, Addresses: addrs}
}

// TestSync (plan 51 §2): the file /etc/resolver/<zone> of macOS follows dns.json; the files of others stay.
func TestSync(t *testing.T) {
	notWindows(t)
	dir := filepath.Join(t.TempDir(), "resolver") // the folder does not exist yet
	f := split("home.internal", "100.64.0.5", "fd10::5")
	if changed, err := Sync(dir, f); err != nil || !changed {
		t.Fatalf("first sync: %v %v", changed, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "home.internal"))
	if err != nil || !strings.Contains(string(b), fmt.Sprintf("nameserver 100.64.0.5\nnameserver fd10::5\nport %d\n", zone.StubPort)) {
		t.Fatalf("the file: %q %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "home.internal")); testplatform.UnixModes() && fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}
	if ok, detail := CheckDir(dir, f); !ok {
		t.Errorf("check: %s", detail)
	}
	if changed, err := Sync(dir, f); err != nil || changed {
		t.Errorf("no change: %v %v", changed, err)
	}
	// The file of the admin of the Mac for another domain stays.
	other := filepath.Join(dir, "corp.example")
	if err := os.WriteFile(other, []byte("nameserver 10.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A new zone: the old file of Magrathea goes.
	g := split("lab.internal", "100.64.0.5")
	if changed, err := Sync(dir, g); err != nil || !changed {
		t.Fatalf("new zone: %v %v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "home.internal")); !os.IsNotExist(err) {
		t.Errorf("the old zone stays: %v", err)
	}
	if ok, _ := CheckDir(dir, f); ok {
		t.Error("check of the old zone")
	}
	// The mode off and Clear: no file of Magrathea; the file of the admin stays.
	if changed, err := Sync(dir, &zone.File{Mode: zone.ModeOff}); err != nil || !changed {
		t.Fatalf("off: %v %v", changed, err)
	}
	if err := Clear(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "lab.internal")); !os.IsNotExist(err) {
		t.Errorf("the file stays in the mode off: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("the file of the admin: %v", err)
	}
}

// TestSyncForeign: a file of the zone that is not of Magrathea, or a link, is not changed or followed.
func TestSyncForeign(t *testing.T) {
	dir := t.TempDir()
	own := filepath.Join(dir, "home.internal")
	if err := os.WriteFile(own, []byte("nameserver 10.9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := split("home.internal", "100.64.0.5")
	if _, err := Sync(dir, f); err == nil || !strings.Contains(err.Error(), "not of Magrathea") {
		t.Fatalf("a foreign file: %v", err)
	}
	if b, _ := os.ReadFile(own); string(b) != "nameserver 10.9.9.9\n" {
		t.Errorf("the foreign file changed: %q", b)
	}
	if ok, _ := CheckDir(dir, f); ok {
		t.Error("check of a foreign file")
	}
	if err := os.Remove(own); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte(marker+" x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, own); err != nil {
		t.Fatal(err)
	}
	if _, err := Sync(dir, f); err == nil {
		t.Error("a link was replaced or followed")
	}
	if b, _ := os.ReadFile(target); string(b) != marker+" x\n" {
		t.Errorf("the target of the link changed: %q", b)
	}
	if err := Clear(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(own); err != nil {
		t.Errorf("Clear removed a link: %v", err)
	}
}

// TestCheckDirFull: the mode full on macOS sends only the zone to the stub resolver; the detail says it.
func TestCheckDirFull(t *testing.T) {
	dir := t.TempDir()
	f := &zone.File{Mode: zone.ModeFull, Zone: "home.internal", Addresses: []string{"100.64.0.5"}, Servers: []string{"9.9.9.9"}}
	if _, err := Sync(dir, f); err != nil {
		t.Fatal(err)
	}
	if ok, detail := CheckDir(dir, f); !ok || !strings.Contains(detail, "not available on macOS") {
		t.Errorf("full: %v %s", ok, detail)
	}
}
