//go:build darwin

package main

import (
	"fmt"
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
