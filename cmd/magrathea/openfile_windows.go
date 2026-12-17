package main

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"

	"github.com/scm2342/magrathea/internal/winpipe"
)

// errElevatedBrowser (S-401): an elevated process (or SYSTEM) opens no browser: ShellExecute would start the handler
// of .html of the user registry with the elevated token. The callers print the link.
var errElevatedBrowser = errors.New("an elevated process opens no browser; open the link in your browser")

// browserAllowed refuses the browser for an elevated process.
func browserAllowed() error {
	if _, admin, err := winpipe.TokenUser(windows.GetCurrentProcessToken()); err != nil || admin {
		return errElevatedBrowser
	}
	return nil
}

// openFile opens a file with the program of the file type (the default browser for .html; plan 52 step i).
func openFile(file string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	path, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	if err := windows.ShellExecute(0, verb, path, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("ShellExecute %s: %w", file, err)
	}
	return nil
}
