//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
)

// removeFile removes a file of the installation and says it.
func removeFile(stdout io.Writer, name string) {
	if err := os.Remove(name); err == nil {
		fmt.Fprintln(stdout, "removed "+name)
	}
}
