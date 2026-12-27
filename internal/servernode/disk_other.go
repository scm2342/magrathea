//go:build !linux && !freebsd && !darwin && !openbsd

package servernode

import "errors"

// diskSpace: a server node does not run on the other systems.
func diskSpace(string) (free, size uint64, err error) { return 0, 0, errors.ErrUnsupported }
