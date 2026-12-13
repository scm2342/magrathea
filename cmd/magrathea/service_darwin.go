//go:build darwin

package main

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// The capabilities of Linux: macOS has none (the children get only their user).
const (
	capNetAdmin       = 12
	capNetBindService = 10
)

// serviceUsers on macOS (plan 51 §2, question 380): the agent as the system user _magrathea; the socket for the
// administrators of the Mac (the group admin); the user who joined may switch and forget (ADR-0070).
var serviceUsers = struct{ agent, group, socketGroup, settingsGroup string }{
	agent: "_magrathea", group: "_magrathea", socketGroup: "admin", settingsGroup: "admin"}

// serviceNebulaFlags: Nebula runs as root and writes the file of the zone in /etc/resolver (plan 51 §2).
var serviceNebulaFlags []string

// serviceSocketDir: the folder of the agent socket has the group admin and the mode 0750 (plan 51, question 380). A
// new file of macOS gets the group of its folder: the socket has the group admin without a chown (the agent is not a
// member of admin), and a user outside admin can not open the folder.
func serviceSocketDir(uint32) (uint32, os.FileMode, error) {
	g, err := user.LookupGroup(serviceUsers.socketGroup)
	if err != nil {
		return 0, 0, fmt.Errorf("the group %s: %w", serviceUsers.socketGroup, err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	return uint32(gid), 0o750, err
}

// serviceKeys: no wrapping keys on macOS (ADR-0081): the device keys are files of mode 0600, as on Alpine, until a
// signed binary can use the system keychain across updates. A state of a test build with the keychain is refused.
func serviceKeys(dir string) (agent, nebula []byte, err error) {
	return nil, nil, keychainState(dir)
}

// serviceNebulaCred is the user of Nebula on macOS: root with the group _magrathea. A utun device and its routes need
// root; macOS has no capability as CAP_NET_ADMIN (plan 51 §2, the conflict of ADR-0002).
func serviceNebulaCred() (*syscall.Credential, error) {
	g, err := user.LookupGroup(serviceUsers.group)
	if err != nil {
		return nil, fmt.Errorf("the group %s: %w (sudo magrathea install makes it)", serviceUsers.group, err)
	}
	gid, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	return &syscall.Credential{Uid: 0, Gid: uint32(gid)}, nil
}

// serviceHostCheck: launchd starts the service; there is no other installation to refuse.
func serviceHostCheck() error { return nil }

// serviceSetup sets the umask of the units (0027): macOS has no no_new_privs and no bounding set.
func serviceSetup() error {
	syscall.Umask(0o027)
	return nil
}

// serviceAttr starts a child as the user cred. macOS has no ambient capabilities and no parent-death signal: launchd
// stops the process group of the service.
func serviceAttr(cred *syscall.Credential, _ uintptr) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: cred}
}

// serviceRootAttr starts a child that stays root (the hooks); launchd stops the process group of the service.
func serviceRootAttr() *syscall.SysProcAttr { return nil }

// The rotation of darwinLog by the service (S-182): a new file at 1000 KB, 5 old files (darwinLog.0 is the newest).
const (
	darwinLogMax  = 1000 * 1024
	darwinLogKeep = 5
)

// serviceOutput (S-182): the service writes darwinLog itself and rotates it by its size; the children write into a
// pipe that the service copies into the log. launchd does not open the file (the plist has no output paths): a file
// that launchd holds open would stay the old file after a rotation. The group admin can read the log (mode 0640).
func serviceOutput() (*os.File, io.Writer, error) {
	gid := -1
	if g, err := user.LookupGroup(serviceUsers.socketGroup); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			gid = n
		}
	}
	l := &rotatingLog{path: darwinLog, max: darwinLogMax, keep: darwinLogKeep, gid: gid}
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
