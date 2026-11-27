// Package contrib has the installation files for Linux with systemd (doc/installation.md): the units, the users, the
// polkit rule of the overlay DNS and the commands magrathea-join, magrathea-server-init and magrathea-server-join. `magrathea install` writes them; package builders can use
// the files directly.
package contrib

import "embed"

// Files are the installation files: bin/, polkit/, systemd/ and sysusers.d/.
//
//go:embed bin polkit systemd sysusers.d
var Files embed.FS
