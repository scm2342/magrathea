package servernode

import "golang.org/x/sys/unix"

// diskSpace returns the free space for this process and the size of the file system of dir, in bytes.
func diskSpace(dir string) (free, size uint64, err error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, 0, err
	}
	block := uint64(s.F_bsize)
	return uint64(max(s.F_bavail, 0)) * block, s.F_blocks * block, nil
}
