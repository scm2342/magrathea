package main

import "syscall"

func pdeathsig(*syscall.SysProcAttr) syscall.Signal { return 0 }
