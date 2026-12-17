package main

import (
	"io"
	"os"
	"time"

	"github.com/scm2342/magrathea/internal/svcstop"
)

// startParentWatch: a child of the service `Magrathea` stops when its standard input ends (plan 52 §4): Windows has no
// SIGTERM. The service closes the pipe to stop the child; the pipe also ends when the service ends. The child stops as
// on SIGTERM (Nebula removes its adapter), and exits after 15 s.
func startParentWatch() {
	if _, ok := takeServiceParent(); !ok {
		return
	}
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		svcstop.Request()
		time.Sleep(15 * time.Second)
		os.Exit(1)
	}()
}
