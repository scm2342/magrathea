package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/scm2342/magrathea/internal/hostdns"
	"github.com/scm2342/magrathea/internal/winpipe"
)

// winExe is the binary of the services in winBinDir.
const winExe = "magrathea.exe"

// wintunPath is the driver library of Nebula, relative to the folder of the binary: the layout that Nebula loads
// (dist\windows\wintun\bin\<arch>\wintun.dll; plan 52 §3).
func wintunPath() string {
	arch := runtime.GOARCH
	if arch == "386" {
		arch = "x86"
	}
	return filepath.Join("dist", "windows", "wintun", "bin", arch, "wintun.dll")
}

// winEnvKey has the variable Path of the machine.
const winEnvKey = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`

// winServices are the two services (plan 52 §4, question 417), in the order to start them.
func winServices() []struct {
	name string
	cfg  mgr.Config
	args []string
} {
	base := mgr.Config{ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal}
	nebula, agentCfg := base, base
	nebula.DisplayName, nebula.ServiceStartName = "Magrathea", "LocalSystem"
	nebula.Description = "Nebula of this Magrathea device (magrathea service)."
	agentCfg.DisplayName, agentCfg.ServiceStartName = "Magrathea agent", `NT SERVICE\`+winpipe.AgentService
	agentCfg.Description = "The agent of this Magrathea device: the configuration and the certificates (magrathea agent)."
	agentCfg.SidType = windows.SERVICE_SID_TYPE_UNRESTRICTED
	return []struct {
		name string
		cfg  mgr.Config
		args []string
	}{
		{winServiceName, nebula, []string{"service", "-dir", defaultAgentDir, "-nebula-socket", defaultNebulaSocket}},
		{winpipe.AgentService, agentCfg, []string{"agent", "-dir", defaultAgentDir, "-nebula-supervised",
			"-nebula-socket", defaultNebulaSocket, "-nebula-socket-group", winpipe.ServiceSID(winpipe.AgentService),
			"-join-file", winJoinFile, "-log-format", "text"}},
	}
}

// winAdmin refuses a process without the rights of an administrator.
func winAdmin(verb string) error {
	sid, elevated, err := processUser()
	if err != nil {
		return err
	}
	if !elevated && sid != winpipe.SIDSystem {
		return fmt.Errorf("the rights of an administrator are necessary: start the shell with \"Run as administrator\", "+
			"then magrathea %s", verb)
	}
	return nil
}

// installMain installs Magrathea on Windows (plan 52 §3): the binary and wintun.dll in %ProgramFiles%\Magrathea, the
// folders of %ProgramData%\Magrathea with their rights, the services MagratheaAgent and Magrathea, the sources of the
// Event Log, and the folder in the Path of the machine. An update is magrathea install of the new binary.
func installMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea install (a device; Windows; in a shell with \"Run as administrator\")")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea install: %v\n", err)
			return 1
		}
		if err := winAdmin("install"); err != nil {
			return fail(err)
		}
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		if note := selfInstallNote(self, filepath.Join(winBinDir, winExe)); note != "" {
			fmt.Fprintln(stderr, "magrathea install: "+note)
		}
		m, err := mgr.Connect()
		if err != nil {
			return fail(err)
		}
		defer func() { _ = m.Disconnect() }()
		// An update: the services stop, so that the binary can change.
		for _, s := range winServices() {
			if err := winStopService(m, s.name); err != nil {
				return fail(err)
			}
		}
		agentSID := winpipe.ServiceSID(winpipe.AgentService)
		if err := secureFolder(winBinFolder(winBinDir, agentSID)); err != nil {
			return fail(err)
		}
		if err := winInstallFile(self, filepath.Join(winBinDir, winExe)); err != nil {
			return fail(err)
		}
		dll, dst := filepath.Join(filepath.Dir(self), wintunPath()), filepath.Join(winBinDir, wintunPath())
		if _, err := os.Stat(dll); err == nil {
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return fail(err)
			}
			if err := winInstallFile(dll, dst); err != nil {
				return fail(err)
			}
		} else if _, err := os.Stat(dst); err != nil {
			fmt.Fprintf(stderr, "magrathea install: no %s: Nebula can not start without it (the zip of the release "+
				"has it next to magrathea.exe)\n", dll)
		}
		if err := secureStateFolders(); err != nil {
			return fail(err)
		}
		for _, s := range winServices() {
			if err := winEnsureService(m, s.name, s.cfg, s.args); err != nil {
				return fail(err)
			}
			if err := eventlog.InstallAsEventCreate(s.name, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil &&
				!isRegistryExists(err) {
				return fail(fmt.Errorf("the source %s of the Event Log: %w", s.name, err))
			}
		}
		if err := winSetPath(true); err != nil {
			return fail(err)
		}
		for _, s := range winServices() {
			if err := winStartService(m, s.name); err != nil {
				return fail(err)
			}
		}
		fmt.Fprintf(stdout, "Installed %s and the services %s and %s.\n", filepath.Join(winBinDir, winExe),
			winpipe.AgentService, winServiceName)
		fmt.Fprintf(stdout, "The state is in %s, the logs in %s. A new shell has the command magrathea.\n", winBase, winLogDir)
		fmt.Fprintln(stdout, "Next: magrathea join <descriptor or link> (in a shell with \"Run as administrator\").")
		return 0
	}
}

// uninstallMain removes the installation of installMain; -purge also removes %ProgramData%\Magrathea (the state, the
// keys and the logs).
func uninstallMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	purge := fs.Bool("purge", false, "also remove the state, the device keys and the logs ("+winBase+")")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: magrathea uninstall [-purge] (in a shell with \"Run as administrator\")")
			return 2
		}
		fail := func(err error) int {
			fmt.Fprintf(stderr, "magrathea uninstall: %v\n", err)
			return 1
		}
		if err := winAdmin("uninstall"); err != nil {
			return fail(err)
		}
		m, err := mgr.Connect()
		if err != nil {
			return fail(err)
		}
		defer func() { _ = m.Disconnect() }()
		for _, s := range winServices() {
			if err := winStopService(m, s.name); err != nil {
				return fail(err)
			}
			if err := winDeleteService(m, s.name); err != nil {
				return fail(err)
			}
			_ = eventlog.Remove(s.name)
		}
		if err := winSetPath(false); err != nil {
			return fail(err)
		}
		if err := (hostdns.RegistryNRPT{Key: hostdns.NRPTKey}).Delete(); err != nil { // a rule of a killed Nebula
			return fail(err)
		}
		later, err := winRemoveBinFolder(winBinDir)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Removed the services %s and %s and %s.\n", winpipe.AgentService, winServiceName, winBinDir)
		if later {
			fmt.Fprintln(stdout, "Windows removes the running binary at the next start.")
		}
		if *purge {
			if err := os.RemoveAll(winBase); err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "Removed %s.\n", winBase)
		} else {
			fmt.Fprintf(stdout, "The state stays in %s (magrathea uninstall -purge removes it).\n", winBase)
		}
		return 0
	}
}

// isRegistryExists: eventlog.InstallAsEventCreate of a source that exists (an update).
func isRegistryExists(err error) bool {
	return strings.Contains(err.Error(), "registry key already exists")
}

// winInstallFile copies src to dst through a new file. A dst that runs (for example the tray of a user) can not change:
// it gets the name dst.old, and the next installation removes it. src that is dst stays.
func winInstallFile(src, dst string) error {
	if a, err := os.Stat(src); err == nil {
		if b, err := os.Stat(dst); err == nil && os.SameFile(a, b) {
			return nil
		}
	}
	_ = os.Remove(dst + ".old")
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		if err := os.Rename(dst, dst+".old"); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	_ = os.Remove(dst + ".old")
	return nil
}

// winRemoveBinFolder removes the folder of the binary. A file that runs (this binary) goes at the next start of
// Windows (MOVEFILE_DELAY_UNTIL_REBOOT); later tells it.
func winRemoveBinFolder(dir string) (later bool, err error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if err := os.RemoveAll(p); err != nil {
			if derr := winDeleteAtBoot(p); derr != nil {
				return false, fmt.Errorf("%s: %w (%v)", p, err, derr)
			}
			later = true
		}
	}
	if later {
		return true, winDeleteAtBoot(dir)
	}
	return false, os.Remove(dir)
}

func winDeleteAtBoot(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

// winEnsureService registers the service name or updates it, with its recovery actions: a start again after 1, 5 and
// 30 seconds, also after an exit with an error (scmExitCode).
func winEnsureService(m *mgr.Mgr, name string, c mgr.Config, args []string) error {
	exe := filepath.Join(winBinDir, winExe)
	s, err := m.OpenService(name)
	if err == nil {
		c.BinaryPathName = syscall.EscapeArg(exe)
		for _, a := range args {
			c.BinaryPathName += " " + syscall.EscapeArg(a)
		}
		err = s.UpdateConfig(c)
	} else {
		s, err = m.CreateService(name, exe, c, args...)
	}
	if err != nil {
		return fmt.Errorf("the service %s: %w", name, err)
	}
	defer s.Close()
	actions := []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}}
	if err := s.SetRecoveryActions(actions, 24*60*60); err != nil {
		return fmt.Errorf("the service %s: %w", name, err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("the service %s: %w", name, err)
	}
	return nil
}

// winStopService stops the service name and waits for the stop (30 seconds). A service that does not exist is no error.
func winStopService(m *mgr.Mgr, name string) error {
	s, err := m.OpenService(name)
	if err != nil {
		return nil
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return fmt.Errorf("the service %s: %w", name, err)
	}
	if st.State == svc.Stopped {
		return nil
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stop the service %s: %w", name, err)
		}
	}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if st, err = s.Query(); err == nil && st.State == svc.Stopped {
			return nil
		}
	}
	return fmt.Errorf("the service %s did not stop in 30 seconds", name)
}

func winStartService(m *mgr.Mgr, name string) error {
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("the service %s: %w", name, err)
	}
	defer s.Close()
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start the service %s: %w", name, err)
	}
	return nil
}

func winDeleteService(m *mgr.Mgr, name string) error {
	s, err := m.OpenService(name)
	if err != nil {
		return nil
	}
	defer s.Close()
	if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return fmt.Errorf("remove the service %s: %w", name, err)
	}
	return nil
}

// winSetPath adds winBinDir to the Path of the machine (add) or removes it, and tells the programs of the session (a
// new shell has the new Path).
func winSetPath(add bool) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, winEnvKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("the Path of the machine: %w", err)
	}
	defer k.Close()
	v, typ, err := k.GetStringValue("Path")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("the Path of the machine: %w", err)
	}
	var changed bool
	if add {
		v, changed = pathListWith(v, winBinDir)
	} else {
		v, changed = pathListWithout(v, winBinDir)
	}
	if !changed {
		return nil
	}
	if typ == registry.SZ {
		err = k.SetStringValue("Path", v)
	} else {
		err = k.SetExpandStringValue("Path", v)
	}
	if err != nil {
		return fmt.Errorf("the Path of the machine: %w", err)
	}
	winBroadcastEnvironment()
	return nil
}

// winBroadcastEnvironment sends WM_SETTINGCHANGE "Environment" to the windows of the session (Explorer reads the new
// Path). An error does not matter: the next login reads it.
func winBroadcastEnvironment() {
	const (
		hwndBroadcast    = 0xffff
		wmSettingChange  = 0x001A
		smtoAbortIfHung  = 0x0002
		broadcastTimeout = 5000
	)
	env, err := windows.UTF16PtrFromString("Environment")
	if err != nil {
		return
	}
	var result uintptr
	_, _, _ = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW").Call(hwndBroadcast, wmSettingChange,
		0, uintptr(unsafe.Pointer(env)), smtoAbortIfHung, broadcastTimeout, uintptr(unsafe.Pointer(&result)))
}
