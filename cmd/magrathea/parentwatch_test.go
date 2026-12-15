package main

import (
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// TestParentWatch (S-371, SR-2026-12-15b): OpenBSD has no parent-death signal: a child of magrathea service ends when
// its parent is not the service any more (a kill -9 of the service), else a new service starts a second agent, Nebula
// and hook runner. The child takes the PID of the service from its environment and removes the variable, so that the
// programs of the hooks do not get it.
func TestParentWatch(t *testing.T) {
	t.Setenv(serviceParentVar, "")
	if _, ok := takeServiceParent(); ok {
		t.Error("a parent without the variable")
	}
	env := serviceParentEnv()
	k, v, _ := cutEnv(env)
	if k != serviceParentVar || v != strconv.Itoa(os.Getpid()) {
		t.Fatalf("the variable: %q", env)
	}
	t.Setenv(serviceParentVar, "4711")
	pid, ok := takeServiceParent()
	if !ok || pid != 4711 {
		t.Errorf("the parent: %d %v", pid, ok)
	}
	if _, set := os.LookupEnv(serviceParentVar); set {
		t.Error("the variable stays for the programs of the hooks")
	}
	var ppid atomic.Int64
	ppid.Store(4711)
	stopped := make(chan struct{})
	go watchParent(4711, func() int { return int(ppid.Load()) }, func() { close(stopped) }, time.Millisecond)
	select {
	case <-stopped:
		t.Fatal("stopped while the parent lives")
	case <-time.After(20 * time.Millisecond):
	}
	ppid.Store(1) // the service ended: init is the parent
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("no stop after the end of the parent")
	}
}

func cutEnv(s string) (string, string, bool) {
	for i := range s {
		if s[i] == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}
