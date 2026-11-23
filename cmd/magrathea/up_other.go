//go:build !linux

package main

import (
	"fmt"
	"io"
)

// upMain: the end-user mode needs Linux in this version (questions 74–76).
func upMain(_ []string, _ io.Reader, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "magrathea up: not available on this platform yet")
	return 1
}

func downMain(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "magrathea down: not available on this platform yet")
	return 1
}

func alive(string) (int, bool) { return 0, false }
