//go:build openbsd || freebsd

package main

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// The capabilities of Linux: the BSDs have none (the children get only their user).
const (
	capNetAdmin       = 12
	capNetBindService = 10
)

// serviceUsers on OpenBSD and FreeBSD (plan 57 §4.1): the agent as the system user _magrathea; the socket and the
// settings for the group wheel (no polkit: only root and wheel use the socket, also for the user who joined; S-373).
var serviceUsers = struct{ agent, group, socketGroup, settingsGroup string }{
	agent: "_magrathea", group: "_magrathea", socketGroup: "wheel", settingsGroup: "wheel"}

// serviceNebulaFlags: Nebula changes no DNS of the host (the unbound keeper, plan 57 step f).
var serviceNebulaFlags []string

// serviceLog is the log of the service (plan 57 §4.1): the service writes it and rotates it itself, as on macOS.
const serviceLog = "/var/log/magrathea.log"

// serviceSocketDir: the folder of the agent socket has the group wheel and the mode 0750. A new file of the BSDs gets
// the group of its folder: the socket has the group wheel without a chown (the agent is not a member of wheel).
func serviceSocketDir(uint32) (uint32, os.FileMode, error) {
	g, err := user.LookupGroup(serviceUsers.socketGroup)
	if err != nil {
		return 0, 0, fmt.Errorf("the group %s: %w", serviceUsers.socketGroup, err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	return uint32(gid), 0o750, err
}

// serviceKeys: no wrapping keys (plan 57 §4.1): the device keys are files of mode 0600, as on Alpine.
func serviceKeys(string) (agent, nebula []byte, err error) { return nil, nil, nil }

// serviceNebulaCred is the user of Nebula: root with the group _magrathea. A TUN device and its routes need root;
// the BSDs have no capability as CAP_NET_ADMIN (plan 57 §4.1, the conflict of ADR-0002 as on macOS).
func serviceNebulaCred() (*syscall.Credential, error) {
	g, err := user.LookupGroup(serviceUsers.group)
	if err != nil {
		return nil, fmt.Errorf("the group %s: %w (magrathea install makes it)", serviceUsers.group, err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	return &syscall.Credential{Uid: 0, Gid: uint32(gid)}, nil
}

// serviceHostCheck: rc.d starts the service; there is no other installation to refuse.
func serviceHostCheck() error { return nil }

// serviceSetup sets the umask of the units (0027).
func serviceSetup() error {
	syscall.Umask(0o027)
	return nil
}

// The rotation of serviceLog (as on macOS, S-182): a new file at 1000 KB, 5 old files.
const (
	serviceLogMax  = 1000 * 1024
	serviceLogKeep = 5
)

// serviceOutput: the service writes serviceLog and rotates it by its size; the children write into a pipe that the
// service copies into the log. The group wheel can read the log (mode 0640).
func serviceOutput() (*os.File, io.Writer, error) { return serviceOutputAt(serviceLog) }

// serviceOutputAt is serviceOutput with the log file path.
func serviceOutputAt(path string) (*os.File, io.Writer, error) {
	gid := -1
	if g, err := user.LookupGroup(serviceUsers.socketGroup); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			gid = n
		}
	}
	l := &rotatingLog{path: path, max: serviceLogMax, keep: serviceLogKeep, gid: gid}
	if err := l.open(); err != nil {
		return nil, nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	go func() { _, _ = io.Copy(l, r) }() // the output of the children, until the pipe ends
	return w, l, nil
}
