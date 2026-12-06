//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/keychain"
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

// serviceKeys reads the two wrapping keys of the device keys from the system keychain (ADR-0080; made the first
// time): agent-key and nebula-key for the agent, nebula-key for Nebula. The file key-protection says "keychain" for the
// posture report. The agent encrypts plain keys of an earlier installation itself.
func serviceKeys(dir string) (agent, nebula []byte, err error) {
	signing, err := keychain.Key(keychainService, "agent-key", 32)
	if err != nil {
		return nil, nil, err
	}
	if nebula, err = keychain.Key(keychainService, "nebula-key", 32); err != nil {
		return nil, nil, err
	}
	if err := generation.WriteFileAtomic(filepath.Join(dir, "key-protection"), []byte("keychain\n"), 0o644); err != nil {
		return nil, nil, err
	}
	return append(signing, nebula...), nebula, nil
}

// keychainService is the service of the items of the system keychain.
const keychainService = "org.magrathea.service"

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
