// Package syscmd finds the helper programs of the daemons (ip, nft, resolvectl) without PATH (F29 of the security
// review): from an absolute path in the environment of the unit (MAGRATHEA_IP, MAGRATHEA_NFT,
// MAGRATHEA_RESOLVECTL; the NixOS module sets them), else from fixed system directories.
package syscmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// dirs are the system directories, in order (tests change them).
var dirs = []string{"/run/current-system/sw/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// Path returns the absolute path of the helper name.
func Path(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, '/') {
		return "", fmt.Errorf("syscmd: %q is not a program name", name)
	}
	env := "MAGRATHEA_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
	if p := os.Getenv(env); p != "" {
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("syscmd: %s=%q is not an absolute path", env, p)
		}
		return p, nil
	}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("syscmd: %s not found in %s (or set %s)", name, strings.Join(dirs, ", "), env)
}

// Command returns the command of the helper name with its absolute path.
func Command(ctx context.Context, name string, args ...string) (*exec.Cmd, error) {
	p, err := Path(name)
	if err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, p, args...), nil
}
