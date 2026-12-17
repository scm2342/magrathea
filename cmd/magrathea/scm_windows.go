package main

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/scm2342/magrathea/internal/svcstop"
	"github.com/scm2342/magrathea/internal/winpipe"
)

// winServiceName is the service of the system Magrathea of `magrathea service` (LocalSystem; plan 52 §4).
const winServiceName = "Magrathea"

// The log files of the services (plan 52 §3): a new file at 5 MB, 5 old files.
const (
	winLogMax  = 5 * 1024 * 1024
	winLogKeep = 5
)

// winServiceOf is the service and the log file of a command that the service control manager starts.
func winServiceOf(cmd string) (name, logFile string, ok bool) {
	switch cmd {
	case "agent":
		return winpipe.AgentService, filepath.Join(winAgentLogDir, "agent.log"), true
	case "service":
		return winServiceName, filepath.Join(winLogDir, "service.log"), true
	}
	return "", "", false
}

// runService runs the command args under the service control manager of Windows (SCM), when the SCM started this
// process: the output goes to the log file of the service, and a stop of the SCM is a stop request (svcstop). It returns
// false when the process is not a service.
func runService(args []string) (int, bool) {
	if is, err := svc.IsWindowsService(); err != nil || !is {
		return 0, false
	}
	if len(args) == 0 {
		return 2, true
	}
	name, logFile, ok := winServiceOf(args[0])
	if !ok {
		return 2, true
	}
	l := &rotatingLog{path: logFile, max: winLogMax, keep: winLogKeep, gid: -1}
	if err := l.open(); err != nil {
		// Before the log file: the Event Log (magrathea install registers the source).
		if el, eerr := eventlog.Open(name); eerr == nil {
			_ = el.Error(1, fmt.Sprintf("magrathea %s: the log file: %v", args[0], err))
			el.Close()
		}
		return 1, true
	}
	h := &scmHandler{run: func() int { return run(args, l, l) }}
	if err := svc.Run(name, h); err != nil {
		fmt.Fprintf(l, "magrathea %s: the service control manager: %v\n", args[0], err)
		return 1, true
	}
	return h.code, true
}

// scmHandler runs a command as a service. A stop or a shutdown of Windows is a stop request.
type scmHandler struct {
	run  func() int
	code int
}

func (h *scmHandler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	done := make(chan int, 1)
	go func() { done <- h.run() }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	stopping := false
	for {
		select {
		case code := <-done:
			h.code = scmExitCode(code, stopping)
			if h.code != 0 {
				// A specific exit code: the SCM uses the recovery actions (a start again).
				return true, uint32(h.code)
			}
			return false, 0
		case r := <-req:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				stopping = true
				status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				svcstop.Request()
			}
		}
	}
}

// scmExitCode is the exit code of a service: a command that ends without a stop request (for example the agent after
// "Forget network") fails, so that the recovery actions start it again, as the service of Unix starts the agent again.
func scmExitCode(code int, stopping bool) int {
	if code == 0 && !stopping {
		return 1
	}
	return code
}
