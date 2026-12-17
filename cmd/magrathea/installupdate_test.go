package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestReplaceFileOldInUse (S-392): an old copy that can not go (on Windows: a tray that runs from magrathea.exe.old
// of the last update) does not stop the next update: the old file gets a new name each time. Here the old copy is a
// directory that is not empty (os.Remove and os.Rename onto it fail, as on Windows for a running binary).
func TestReplaceFileOldInUse(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "new.exe"), filepath.Join(dir, "magrathea.exe")
	for p, b := range map[string]string{src: "new", dst: "old", filepath.Join(dst+".old", "x"): "busy"} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []string{"new", "newer"} {
		if i == 1 {
			if err := os.WriteFile(src, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := replaceFile(src, dst); err != nil {
			t.Fatalf("update %d: %v", i, err)
		}
		if b, _ := os.ReadFile(dst); string(b) != want {
			t.Errorf("update %d: %q", i, b)
		}
	}
	// The old copies that can go are gone; the busy one stays.
	left, _ := filepath.Glob(dst + ".old*")
	if len(left) != 1 || left[0] != dst+".old" {
		t.Errorf("old copies: %v", left)
	}
}

// TestServicesStoppedFor (S-392): an update stops the services; when a step after the stop fails (also the stop of a
// later service), the services start again, and the error stays.
func TestServicesStoppedFor(t *testing.T) {
	boom := errors.New("boom")
	for _, c := range []struct {
		name      string
		stopFail  string
		bodyErr   error
		wantStart []string
	}{
		{"ok", "", nil, nil},
		{"body fails", "", boom, []string{"a", "b"}},
		{"second stop fails", "b", nil, []string{"a"}},
	} {
		var started []string
		ran := false
		err := servicesStoppedFor([]string{"a", "b"},
			func(s string) error {
				if s == c.stopFail {
					return boom
				}
				return nil
			},
			func(s string) error { started = append(started, s); return nil },
			func() error { ran = true; return c.bodyErr })
		if (c.bodyErr != nil || c.stopFail != "") != errors.Is(err, boom) {
			t.Errorf("%s: error %v", c.name, err)
		}
		if ran == (c.stopFail != "") {
			t.Errorf("%s: the update ran %v", c.name, ran)
		}
		if !slices.Equal(started, c.wantStart) {
			t.Errorf("%s: started %v, want %v", c.name, started, c.wantStart)
		}
	}
}
