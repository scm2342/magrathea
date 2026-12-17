package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/contrib"
)

// TestServerInitEmptyRootKey (S-375, SR-2026-12-15b): magrathea-server-init with an empty value of -root-key (for
// example an unset shell variable) stops before server init. Before, server init wrote the offline root key into the
// temporary directory, the script removed it and exited 0: the network had no root key. Linux and the BSDs.
func TestServerInitEmptyRootKey(t *testing.T) {
	needServerNode(t)
	linux, err := fs.ReadFile(contrib.Files, "bin/magrathea-server-init")
	if err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string][]byte{"linux": linux, "openbsd": serverInitScript("openbsd", "/usr/local/sbin"),
		"freebsd": serverInitScript("freebsd", "/usr/local/sbin")} {
		for _, args := range [][]string{{"-root-key", ""}, {"-root-key="}} {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			called := filepath.Join(dir, "called")
			// The fakes: install and chown do nothing; runuser and chroot (server init) write the key of -root-key.
			fake := "#!/bin/sh\ntouch " + called + "\nprev=''\nfor a do\n  case $a in -root-key=*) k=${a#*=}; echo key > \"$k\" ;; esac\n" +
				"  [ \"$prev\" = -root-key ] && echo key > \"$a\"\n  prev=$a\ndone\nexit 0\n"
			for f, text := range map[string]string{"install": "#!/bin/sh\nexit 0\n", "chown": "#!/bin/sh\nexit 0\n",
				"runuser": fake, "chroot": fake} {
				if err := os.WriteFile(filepath.Join(bin, f), []byte(text), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(dir, "magrathea-server-init")
			if err := os.WriteFile(path, script, 0o755); err != nil {
				t.Fatal(err)
			}
			c := exec.Command("sh", append([]string{path, "-network", "lab", "-root-on-node"}, args...)...)
			c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "TMPDIR="+dir)
			out, err := c.CombinedOutput()
			if err == nil {
				t.Errorf("%s %q: exit status 0: %s", name, args, out)
			}
			if _, serr := os.Stat(called); serr == nil {
				t.Errorf("%s %q: server init ran", name, args)
			}
			if err != nil && !strings.Contains(string(out), "-root-key") {
				t.Errorf("%s %q: the message %q", name, args, out)
			}
		}
	}
}
