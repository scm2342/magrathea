package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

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
