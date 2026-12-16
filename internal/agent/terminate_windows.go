package agent

import "os"

// terminate stops the process pid. Windows has no SIGTERM: the process ends at once (TerminateProcess). Windows runs
// Nebula as a service (plan 52 §4), not with `magrathea up`; this is only the path of ProcessSwitcher.
func terminate(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}
