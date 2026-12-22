//go:build !unix

package devservice

import "errors"

// CheckUnixDirs is not there: a backend on a unix socket is only for the services of a Linux device (plan 64 §4).
func CheckUnixDirs(string, uint32) error { return errors.ErrUnsupported }
