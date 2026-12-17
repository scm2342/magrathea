//go:build darwin && !magrathea_agent

package main

import (
	"context"
	"io"

	"github.com/scm2342/magrathea/internal/tray"
)

// runUI runs the tray in the menu bar of macOS (plan 51, ADR-0080). AppKit needs the main thread: the event loop
// runs here, and the loop of the tray runs in a goroutine. When the loop ends (Quit, a signal), the program ends.
func (t *trayApp) runUI(ctx context.Context, actions chan tray.Action, o tray.Options) error {
	mb, err := tray.NewMenuBar(func(a tray.Action) { actions <- a })
	if err != nil {
		return err
	}
	go func() {
		if err := tray.Run(ctx, t, mb, actions, o); err != nil {
			t.log.Error("the tray stopped", "error", err)
		}
		t.stopGUI() // the end of the event loop ends the process: the deferred calls of run do not run
		mb.Stop()
	}()
	mb.RunMain()
	return nil
}

// trayLogOutput is the output of the log of the tray: the standard error output.
func trayLogOutput(stderr io.Writer) io.Writer { return stderr }
