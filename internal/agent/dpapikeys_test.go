package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeProtector "encrypts" with a prefix of the name (DPAPI is only on Windows; level A tests DPAPI itself).
type fakeProtector struct{ fail bool }

func (f fakeProtector) Protect(data []byte, name string) ([]byte, error) {
	if f.fail {
		return nil, errors.New("protect failed")
	}
	return append([]byte(name+":"), data...), nil
}

func (f fakeProtector) Unprotect(b []byte, name string) ([]byte, error) {
	rest, ok := bytes.CutPrefix(b, []byte(name+":"))
	if !ok {
		return nil, errors.New("wrong name")
	}
	return rest, nil
}

// TestDPAPIKeys: the first start makes two wrapping keys as blobs and writes the protection dpapi; the next start
// reads the same keys.
func TestDPAPIKeys(t *testing.T) {
	dir := t.TempDir()
	if s, n, err := dpapiKeys(dir, nil); s != nil || n != nil || err != nil {
		t.Fatalf("no protector: %x %x %v", s, n, err)
	}
	s, n, err := dpapiKeys(dir, fakeProtector{})
	if err != nil || len(s) != 32 || len(n) != 32 || bytes.Equal(s, n) {
		t.Fatalf("protectedKeys = %x %x %v", s, n, err)
	}
	for _, f := range []string{DPAPIAgentKey, DPAPINebulaKey} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	if p := keyProtection(SealedKeys{}, dir); p != "dpapi" {
		t.Fatalf("keyProtection = %q", p)
	}
	s2, n2, err := dpapiKeys(dir, fakeProtector{})
	if err != nil || !bytes.Equal(s, s2) || !bytes.Equal(n, n2) {
		t.Fatalf("second start: %x %x %v", s2, n2, err)
	}
	// The keys of the device with these wrapping keys open after a new start.
	k := SealedKeys{Dir: filepath.Join(dir, "keys"), Signing: s, Nebula: n}
	if _, _, err := k.Make(SlotCurrent); err != nil {
		t.Fatal(err)
	}
	k2 := SealedKeys{Dir: k.Dir, Signing: s2, Nebula: n2}
	if _, err := k2.Signer(SlotCurrent); err != nil {
		t.Fatal(err)
	}
}

// TestDPAPIKeysNoNewKeysForSealed: without the blobs, encrypted keys of the device stay; the agent does not make
// new wrapping keys (they can not open the old keys).
func TestDPAPIKeysNoNewKeysForSealed(t *testing.T) {
	for _, slot := range []string{"", SlotNext} {
		dir := t.TempDir()
		kd := filepath.Join(dir, "keys", slot)
		if err := os.MkdirAll(kd, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(kd, SealedSigning), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := dpapiKeys(dir, fakeProtector{}); err == nil || !strings.Contains(err.Error(), DPAPIAgentKey) {
			t.Fatalf("slot %q: err = %v", slot, err)
		}
		if _, err := os.Stat(filepath.Join(dir, DPAPIAgentKey)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("slot %q: a new blob: %v", slot, err)
		}
	}
}

// TestDPAPIKeysPartial: one blob of an interrupted first start: without encrypted keys, two new blobs; a blob
// that does not open is an error.
func TestDPAPIKeysPartial(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, DPAPIAgentKey), []byte("agent-key:"+strings.Repeat("a", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	s, n, err := dpapiKeys(dir, fakeProtector{})
	if err != nil || len(s) != 32 || len(n) != 32 {
		t.Fatalf("partial: %x %x %v", s, n, err)
	}
	if err := os.WriteFile(filepath.Join(dir, DPAPINebulaKey), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dpapiKeys(dir, fakeProtector{}); err == nil {
		t.Fatal("a blob that does not open")
	}
	if err := os.WriteFile(filepath.Join(dir, DPAPINebulaKey), []byte("nebula-key:short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dpapiKeys(dir, fakeProtector{}); err == nil {
		t.Fatal("a key of the wrong length")
	}
	if _, _, err := dpapiKeys(t.TempDir(), fakeProtector{fail: true}); err == nil {
		t.Fatal("a failed protect")
	}
}
