//go:build unix

package main

import (
	"fmt"
	"io"
	"os"
	"syscall"
)

// readWrappingKey reads a wrapping key of 32 bytes as root from a folder that a user can change (SR-2026-12-26b,
// S-575): no link is followed, the open does not wait for a FIFO, and only a regular file of 32 bytes is read.
func readWrappingKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() != 32 {
		return nil, fmt.Errorf("%s: not a file of 32 bytes", path)
	}
	b := make([]byte, 32)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}
