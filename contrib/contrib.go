// Package contrib has the installation files for Linux with systemd (README.md): the units, the users and the
// commands magrathea-join and magrathea-server-init. `magrathea install` writes them; package builders can use
// the files directly.
package contrib

import "embed"

// Files are the installation files: bin/, systemd/ and sysusers.d/.
//
//go:embed bin systemd sysusers.d
var Files embed.FS
