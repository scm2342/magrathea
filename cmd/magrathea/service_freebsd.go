package main

import "syscall"

// serviceAttr starts a child as the user cred; it ends with the supervisor (the parent-death signal of FreeBSD).
func serviceAttr(cred *syscall.Credential, _ uintptr) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Credential: cred, Pdeathsig: syscall.SIGTERM}
}

// serviceRootAttr starts a child that stays root (the hooks); it ends with the supervisor (S-297).
func serviceRootAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM} }
