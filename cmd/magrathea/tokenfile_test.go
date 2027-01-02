//go:build !magrathea_agent

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/testplatform"
)

// TestTokenOutBeforeTheChange (S-678): create and rotate open the file of -out before they make the change; a path that
// can not be written is the first error.
func TestTokenOutBeforeTheChange(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing", "wonko.token")
	list := &apiv1.ListGatekeepersResponse{Enabled: true, Gatekeepers: []*apiv1.GatekeeperInfo{{Id: "gtk_1", Name: "wonko"}}}
	for verb, args := range map[string][]string{"rotate": {"-out", missing, "wonko"},
		"create": {"-out", missing, "-name", "zaphod", "-group", "managed"}} {
		if _, err := runGatekeeperRead(t, list, verb, args...); err == nil || !strings.Contains(err.Error(), "-out: ") {
			t.Errorf("%s: %v", verb, err)
		}
	}
}

// TestTokenFile (S-678): a refused change keeps the old file and leaves no new one; an unknown result keeps the new
// token; an accepted change replaces the file (mode 0600), also through a link.
func TestTokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wonko.token")
	if err := os.WriteFile(path, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	names := func() string {
		l, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range l {
			out = append(out, e.Name())
		}
		return strings.Join(out, " ")
	}
	open := func(path string) *tokenFile {
		t.Helper()
		f, err := openTokenFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.write("MGK1:new"); err != nil {
			t.Fatal(err)
		}
		return f
	}
	content := func() string { b, _ := os.ReadFile(path); return string(b) }

	f := open(path)
	refused := connect.NewError(connect.CodePermissionDenied, errors.New("refused"))
	if err := f.failed(refused); !errors.Is(err, refused) || strings.Contains(err.Error(), "token") {
		t.Errorf("a refusal: %v", err)
	}
	f.close()
	if content() != "old\n" || names() != "wonko.token" {
		t.Errorf("after a refusal: %q, the files %s", content(), names())
	}

	f = open(path)
	err := f.failed(connect.NewError(connect.CodeUnavailable, errors.New("the connection broke")))
	f.close()
	_, name, _ := strings.Cut(err.Error(), "The new token is in ")
	name, _, _ = strings.Cut(name, ": keep")
	if b, rerr := os.ReadFile(name); rerr != nil || string(b) != "MGK1:new\n" || content() != "old\n" {
		t.Errorf("an unknown result: %v %q %v", err, b, rerr)
	}
	_ = os.Remove(name)

	to := path
	if testplatform.UnixModes() {
		to = filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(path, to); err != nil {
			t.Fatal(err)
		}
	}
	f = open(to)
	if err := f.commit("MGK1:new"); err != nil {
		t.Fatal(err)
	}
	f.close()
	fi, err := os.Stat(path)
	if err != nil || testplatform.UnixModes() && fi.Mode().Perm() != 0o600 || content() != "MGK1:new\n" || names() != "wonko.token" {
		t.Errorf("after the change: %v %q, the files %s", fi, content(), names())
	}
}
