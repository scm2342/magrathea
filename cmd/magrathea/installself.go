package main

import (
	"fmt"
	"os"
)

// selfInstallNote is the note of an installation from the installed binary itself (S-385): the binary copies no new
// version. On Windows the Path of the computer (%ProgramFiles%\Magrathea) comes before the shim of Scoop, so
// "magrathea install" after "scoop update" runs the old binary. Empty: self is another binary, or nothing is installed.
func selfInstallNote(self, installed string) string {
	a, err := os.Stat(self)
	if err != nil {
		return ""
	}
	b, err := os.Stat(installed)
	if err != nil || !os.SameFile(a, b) {
		return ""
	}
	return fmt.Sprintf("this is the installed binary (%s): it copies no new version, and only registers the services "+
		"again. For an update, run the install of the new binary: in the folder of the new zip .\\magrathea.exe install, "+
		"or after scoop update: & \"$(scoop prefix magrathea)\\magrathea.exe\" install", installed)
}
