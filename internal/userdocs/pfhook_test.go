package userdocs

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestPFHookFailsClosed (S-362, SR-2026-12-15b): the pf hook of doc/admin/routing.md loads the rules only when
// magrathea gateway rules succeeded. Before, the pipe gave pfctl an empty input after an error: an empty anchor, and
// the hook reported success.
func TestPFHookFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the pf hook is a shell script of a gateway of a BSD")
	}
	page, err := Read("doc/admin/routing.md")
	if err != nil {
		t.Fatal(err)
	}
	var hook string
	for _, block := range strings.Split(page, "```")[1:] {
		if strings.Contains(block, "pfctl -a magrathea") && strings.Contains(block, "#!/bin/sh") {
			hook = strings.TrimPrefix(block, "sh\n")
		}
	}
	if hook == "" {
		t.Fatal("no pf hook in doc/admin/routing.md")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded := filepath.Join(dir, "loaded")
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("pfctl", "cat > "+loaded+"\n")
	hookPath := filepath.Join(dir, "10-pf")
	if err := os.WriteFile(hookPath, []byte(strings.ReplaceAll(hook, "/usr/local/sbin/magrathea",
		filepath.Join(bin, "magrathea"))), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func() error {
		c := exec.Command("sh", hookPath, "routes-changed")
		c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		out, err := c.CombinedOutput()
		t.Logf("hook: %s", out)
		return err
	}
	write("magrathea", "echo 'magrathea gateway rules: no routing.json' >&2\nexit 1\n")
	if err := run(); err == nil {
		t.Error("the hook succeeded after an error of gateway rules")
	}
	if _, err := os.Stat(loaded); err == nil {
		t.Error("pfctl ran after an error of gateway rules (an empty anchor)")
	}
	write("magrathea", "echo 'block in quick on $magrathea_if'\n")
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(loaded); !strings.Contains(string(b), "block in quick on $magrathea_if") {
		t.Errorf("pfctl got %q", b)
	}
}
