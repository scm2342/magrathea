//go:build magrathea_nodocs

// Package magrathea has the user documentation for the binary (plans/22). This file is the build for the VM tests
// (build tag magrathea_nodocs, plan 14, IDEA-0056): one stub page instead of README.md and doc/, so that a change of
// the documentation does not build the VM tests again. The release and the packages have the full documentation.
package magrathea

import (
	"io/fs"
	"testing/fstest"
)

// Docs are one stub page: README.md.
var Docs fs.FS = fstest.MapFS{
	"README.md": {Data: []byte("# Magrathea\n\nThis build has no user documentation (the build tag magrathea_nodocs" +
		" of the VM tests). The documentation is in the release and at https://github.com/scm2342/magrathea.\n")},
}
