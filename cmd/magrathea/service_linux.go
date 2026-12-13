//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

// serviceUsers are the users and groups of the systemd units (contrib/sysusers.d).
var serviceUsers = struct{ agent, group, socketGroup, settingsGroup string }{
	agent: "magrathea", group: "magrathea", socketGroup: "magrathea-users", settingsGroup: "magrathea-settings"}

// serviceNebulaFlags: without systemd-resolved integration of the root parent, Nebula does not set the link DNS
// (Alpine).
var serviceNebulaFlags = []string{"-resolved=false"}

// serviceSocketDir: the folder of the agent socket as RuntimeDirectory of the unit (the socket has its group).
func serviceSocketDir(agentGid uint32) (uint32, os.FileMode, error) { return agentGid, 0o755, nil }

// serviceKeys: Alpine has no protection of the device keys (plain files, plan 42 §2.4).
func serviceKeys(string) (agent, nebula []byte, err error) { return nil, nil, nil }

// serviceNebulaCred is the user of Nebula: magrathea-nebula with the group magrathea (only CAP_NET_ADMIN).
func serviceNebulaCred() (*syscall.Credential, error) {
	return serviceCred("magrathea-nebula", serviceUsers.group)
}

// serviceHostCheck refuses a host where the systemd units of Magrathea run.
func serviceHostCheck() error {
	if systemdActive() {
		return errors.New("the systemd units of Magrathea run on this host; use them, or stop them first")
	}
	return nil
}

// serviceSetup makes the TUN device (without udev or systemd, nothing makes it on Alpine) and sets the restrictions of
// the units that a process can set itself (S-100); the children inherit them.
func serviceSetup() error {
	if err := serviceTun(); err != nil {
		return err
	}
	return serviceHarden()
}

// serviceAttr starts a child as the user cred with only the ambient capability capability; it ends with the
// supervisor.
func serviceAttr(cred *syscall.Credential, capability uintptr) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: cred, AmbientCaps: []uintptr{capability}, Pdeathsig: syscall.SIGTERM}
}

// serviceRootAttr starts a child that stays root (the hooks); it ends with the supervisor (S-297).
func serviceRootAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM} }

// serviceTun makes /dev/net/tun when it does not exist: the module tun, else the device node (character device 10:200,
// mode 0666, as the kernel makes it). Nebula runs without root and can not make it.
func serviceTun() error {
	const tun = "/dev/net/tun"
	if _, err := os.Stat(tun); err == nil {
		return nil
	}
	_ = exec.Command("modprobe", "tun").Run()
	if _, err := os.Stat(tun); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(tun), 0o755); err != nil {
		return err
	}
	if err := syscall.Mknod(tun, syscall.S_IFCHR|0o666, 10<<8|200); err != nil {
		return fmt.Errorf("make %s: %w", tun, err)
	}
	return os.Chmod(tun, 0o666)
}

// serviceKeepCaps are the capabilities that stay in the bounding set of the supervisor after its setup (S-100): it
// starts the children as other users (SETUID, SETGID), gives them CAP_NET_BIND_SERVICE and CAP_NET_ADMIN, signals
// them (KILL), and reads the files of the agent (DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, CHOWN). The children get
// only their ambient capability; no_new_privs stops each other way to more.
var serviceKeepCaps = []uintptr{unix.CAP_CHOWN, unix.CAP_DAC_OVERRIDE, unix.CAP_DAC_READ_SEARCH, unix.CAP_FOWNER,
	unix.CAP_KILL, unix.CAP_SETGID, unix.CAP_SETUID, capNetBindService, capNetAdmin}

// serviceHarden sets, after the setup, what the units have and a process can set itself (S-100, question 316): umask
// 0027 (UMask=0027), no_new_privs (NoNewPrivileges=yes) and the bounding set of serviceKeepCaps, on each thread (they
// are attributes of a thread; the children inherit them). The read-only system and the system call filter of the
// units are the accepted limit of Alpine (plan 42 §2.4).
func serviceHarden() error {
	syscall.Umask(0o027)
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %w", e)
	}
	for c := uintptr(0); c <= unix.CAP_LAST_CAP; c++ {
		if slices.Contains(serviceKeepCaps, c) {
			continue
		}
		if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_CAPBSET_DROP, c, 0); e != 0 &&
			e != syscall.EINVAL { // EINVAL: the kernel does not know the capability
			return fmt.Errorf("the bounding set (capability %d): %w", c, e)
		}
	}
	return nil
}

// serviceOutput: on Alpine the output of the service and of its children goes to syslog (the OpenRC service, S-98).
func serviceOutput() (*os.File, io.Writer, error) { return nil, nil, nil }
