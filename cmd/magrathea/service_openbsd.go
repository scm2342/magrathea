package main

import "syscall"

// serviceAttr starts a child as the user cred. OpenBSD has no parent-death signal: rc.d stops the service, and the
// service stops its children.
func serviceAttr(cred *syscall.Credential, _ uintptr) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: cred}
}

// serviceRootAttr starts a child that stays root (the hooks).
func serviceRootAttr() *syscall.SysProcAttr { return nil }
