//go:build !magrathea_agent

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/scm2342/magrathea/internal/tray"
)

// runUI runs the tray with the icon in the notification area of Windows (plan 52 step i). The window of the icon has
// its own thread (tray.NewNotifyIcon); the loop of the tray runs here until ctx ends or the user quits.
func (t *trayApp) runUI(ctx context.Context, actions chan tray.Action, o tray.Options) error {
	ni, err := tray.NewNotifyIcon(func(a tray.Action) { actions <- a })
	if err != nil {
		return err
	}
	defer ni.Close()
	return tray.Run(ctx, t, ni, actions, o)
}

var (
	kernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	pGetConsoleProcessList       = kernel32.NewProc("GetConsoleProcessList")
	pFreeConsole                 = kernel32.NewProc("FreeConsole")
	trayLogMax             int64 = 1 << 20
)

// trayLogOutput: a tray with its own console window (a start through the Run key or from Explorer: no other process
// uses the console) leaves the console, so the window closes, and logs into %LOCALAPPDATA%\magrathea\tray.log
// (1 MiB, 2 old files). In a terminal it logs to the standard error output.
func trayLogOutput(stderr io.Writer) io.Writer {
	var pids [2]uint32
	n, _, _ := pGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), 2)
	if n != 1 {
		return stderr
	}
	_, _, _ = pFreeConsole.Call()
	dir, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		return io.Discard
	}
	dir = filepath.Join(dir, "magrathea")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return io.Discard
	}
	l := &rotatingLog{path: filepath.Join(dir, "tray.log"), max: trayLogMax, keep: 2, gid: -1}
	if err := l.open(); err != nil {
		return io.Discard
	}
	return l
}
