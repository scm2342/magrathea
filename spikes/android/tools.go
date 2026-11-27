//go:build tools

// The tools of the build: gomobile and gobind, and the bind package that gomobile needs in the module.
package tools

import (
	_ "golang.org/x/mobile/bind"
	_ "golang.org/x/mobile/cmd/gobind"
	_ "golang.org/x/mobile/cmd/gomobile"
)
