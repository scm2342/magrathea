//go:build linux || freebsd || darwin

package servernode

import "golang.org/x/sys/unix"

// diskSpace returns the free space for this process and the size of the file system of dir, in bytes.
func diskSpace(dir string) (free, size uint64, err error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, 0, err
	}
	block := uint64(s.Bsize)                                       //nolint:gosec,unconvert // the types are different on each system
	return uint64(max(s.Bavail, 0)) * block, s.Blocks * block, nil //nolint:gosec,unconvert // FreeBSD: negative in the reserve
}
