package main

import (
	"os"
	"strconv"
	"time"
)

// serviceParentVar has the PID of magrathea service for its children (S-371): OpenBSD has no parent-death signal.
const serviceParentVar = "MAGRATHEA_SERVICE_PID"

// serviceParentEnv is the variable for the children of this service.
func serviceParentEnv() string { return serviceParentVar + "=" + strconv.Itoa(os.Getpid()) }

// takeServiceParent returns the PID of the service and removes the variable: the programs of the hooks do not get it.
func takeServiceParent() (int, bool) {
	v, ok := os.LookupEnv(serviceParentVar)
	if !ok {
		return 0, false
	}
	_ = os.Unsetenv(serviceParentVar)
	pid, err := strconv.Atoi(v)
	return pid, err == nil && pid > 1
}

// watchParent calls stop when the parent of this process is not pid any more (each interval).
func watchParent(pid int, getppid func() int, stop func(), interval time.Duration) {
	for getppid() == pid {
		time.Sleep(interval)
	}
	stop()
}
