package main

import (
	"os"
	"syscall"
	"time"
)

// startParentWatch: a child of magrathea service ends with the service (S-371): SIGTERM to itself (its normal end:
// Nebula removes its zone and its device), and the exit after 15 s.
func startParentWatch() {
	pid, ok := takeServiceParent()
	if !ok {
		return
	}
	go watchParent(pid, os.Getppid, func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(15 * time.Second)
		os.Exit(1)
	}, 2*time.Second)
}
