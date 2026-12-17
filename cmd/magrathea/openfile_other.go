//go:build !windows

package main

import (
	"os/exec"
	"runtime"
)

// openFile opens a file with the program of the desktop (xdg-open; macOS: open).
func openFile(file string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	cmd := exec.Command(name, file)
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// browserAllowed: the other systems open the browser (refer to openfile_windows.go).
func browserAllowed() error { return nil }
