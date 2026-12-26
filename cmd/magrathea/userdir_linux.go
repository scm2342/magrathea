//go:build linux

package main

// The files of `sudo magrathea up` in the directory of the user (F25 of the security review of 0.11.0). The user
// (and each program of the user) controls this directory. Thus root opens each path below it without symbolic
// links (openat2 with RESOLVE_NO_SYMLINKS and RESOLVE_BENEATH), makes each file that it writes new (a hard link
// of the user stays as it is), and gives the files to the user by the file descriptor, not by the path.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// userDir is the home directory of the user of `up`. Its path is from the user database (root controls it); the
// paths below it are relative.
type userDir struct {
	fd       int
	uid, gid int
}

func openUserDir(home string, uid, gid int) (*userDir, error) {
	fd, err := unix.Open(home, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: home, Err: err}
	}
	return &userDir{fd: fd, uid: uid, gid: gid}, nil
}

func (d *userDir) close() { _ = unix.Close(d.fd) }

// openat opens rel below the directory, without symbolic links.
func (d *userDir) openat(dirfd int, rel string, flags int, mode uint32) (int, error) {
	fd, err := unix.Openat2(dirfd, rel, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW),
		Mode: uint64(mode), Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: rel, Err: err}
	}
	return fd, nil
}

// parent opens the directory of rel and returns it with the last component.
func (d *userDir) parent(rel string) (int, string, error) {
	dir, base := filepath.Split(filepath.Clean(rel))
	if base == "" || base == "." || base == ".." {
		return -1, "", fmt.Errorf("path %q: no file name", rel)
	}
	if dir == "" {
		dir = "."
	}
	fd, err := d.openat(d.fd, dir, unix.O_PATH|unix.O_DIRECTORY, 0)
	return fd, base, err
}

// mkdirAll makes rel and its missing parents; each new directory goes to the user.
func (d *userDir) mkdirAll(rel string, mode uint32) error {
	cur, err := unix.Dup(d.fd)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(cur) }()
	for _, name := range strings.Split(filepath.Clean(rel), "/") {
		if name == "." || name == "" {
			continue
		}
		created := true
		if err := unix.Mkdirat(cur, name, mode); errors.Is(err, unix.EEXIST) {
			created = false
		} else if err != nil {
			return &os.PathError{Op: "mkdir", Path: rel, Err: err}
		}
		next, err := d.openat(cur, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		_ = unix.Close(cur)
		cur = next
		if created {
			if err := unix.Fchown(cur, d.uid, d.gid); err != nil {
				return &os.PathError{Op: "chown", Path: rel, Err: err}
			}
		}
	}
	return nil
}

// create makes rel new (a file or a link with this name goes first) and gives it to the user.
func (d *userDir) create(rel string, mode uint32, append bool) (*os.File, error) {
	dirfd, base, err := d.parent(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dirfd) }()
	if err := unix.Unlinkat(dirfd, base, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return nil, &os.PathError{Op: "remove", Path: rel, Err: err}
	}
	flags := unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL
	if append {
		flags |= unix.O_APPEND
	}
	fd, err := d.openat(dirfd, base, flags, mode)
	if err != nil {
		return nil, err
	}
	if err := unix.Fchown(fd, d.uid, d.gid); err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "chown", Path: rel, Err: err}
	}
	return os.NewFile(uintptr(fd), rel), nil
}

func (d *userDir) writePid(rel string, pid int) error {
	f, err := d.create(rel, 0o644, false)
	if err != nil {
		return err
	}
	_, err = f.WriteString(strconv.Itoa(pid) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// readPid reads a pid file (0: no file or no pid).
func (d *userDir) readPid(rel string) int {
	fd, err := d.openat(d.fd, rel, unix.O_RDONLY, 0)
	if err != nil {
		return 0
	}
	f := os.NewFile(uintptr(fd), rel)
	defer func() { _ = f.Close() }()
	b := make([]byte, 32)
	n, _ := f.Read(b)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b[:n])))
	return pid
}

// readBeneath reads file below the directory dir (at most max bytes). Symbolic links are permitted only when they
// stay below dir (the link current of the generations, plans/18).
func (d *userDir) readBeneath(dir, file string, max int64) ([]byte, error) {
	dirfd, err := d.openat(d.fd, dir, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dirfd) }()
	fd, err := unix.Openat2(dirfd, file, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: file, Err: err}
	}
	f := os.NewFile(uintptr(fd), file)
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		err = fmt.Errorf("%s: larger than %d bytes", file, max)
	}
	return b, err
}

// alive reports whether the process of the pid file runs (signal 0 only).
func (d *userDir) alive(rel string) (int, bool) {
	pid := d.readPid(rel)
	if pid <= 0 {
		return 0, false
	}
	err := syscall.Kill(pid, 0)
	return pid, err == nil || errors.Is(err, syscall.EPERM)
}

func (d *userDir) remove(rel string) error {
	dirfd, base, err := d.parent(rel)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirfd) }()
	if err := unix.Unlinkat(dirfd, base, 0); err != nil {
		return &os.PathError{Op: "remove", Path: rel, Err: err}
	}
	return nil
}

// removeAll removes rel and everything below it (a missing rel is not an error). Each directory is opened by its
// file descriptor with O_NOFOLLOW, and each name is removed relative to it: a link of the user is removed, never
// followed, so that a removal by root does not leave the directory (F25).
func (d *userDir) removeAll(rel string) error {
	dirfd, base, err := d.parent(rel)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirfd) }()
	return removeAt(dirfd, base, rel)
}

func removeAt(dirfd int, name, path string) error {
	err := unix.Unlinkat(dirfd, name, 0)
	if err == nil || errors.Is(err, unix.ENOENT) {
		return nil
	}
	if !errors.Is(err, unix.EISDIR) {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	dir := os.NewFile(uintptr(fd), path)
	names, err := dir.Readdirnames(-1)
	for _, n := range names {
		if err == nil {
			err = removeAt(fd, n, filepath.Join(path, n))
		}
	}
	_ = dir.Close()
	if err != nil {
		return err
	}
	if err := unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "remove", Path: path, Err: err}
	}
	return nil
}

// openLog opens a log for appending: the existing file when it is a regular file of the user with one link, else
// a new file.
func (d *userDir) openLog(rel string) (*os.File, error) {
	if fd, err := d.openat(d.fd, rel, unix.O_WRONLY|unix.O_APPEND, 0); err == nil {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Nlink == 1 && int(st.Uid) == d.uid {
			return os.NewFile(uintptr(fd), rel), nil
		}
		_ = unix.Close(fd)
	}
	return d.create(rel, 0o640, true)
}

// errNotOwned: a name is not a regular file of the user with one link (a FIFO, a directory, a device, a hard link,
// a file of another owner).
var errNotOwned = errors.New("not a regular file of the user with one link")

// openOwned opens rel only when it is a regular file of the user with one link (S-573): without a symbolic link,
// without a block (O_NONBLOCK: a FIFO of the user must not stop root), and checked with fstat on the descriptor, so
// that each later operation (the size, a read, the truncation) uses the same file.
func (d *userDir) openOwned(rel string, flags int) (*os.File, error) {
	fd, err := d.openat(d.fd, rel, flags|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "fstat", Path: rel, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != d.uid {
		_ = unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: rel, Err: errNotOwned}
	}
	return os.NewFile(uintptr(fd), rel), nil
}

// exists reports whether rel is there (each kind of file, also a link; a link is not followed). An error other than
// "no such file" counts as there.
func (d *userDir) exists(rel string) bool {
	dirfd, base, err := d.parent(rel)
	if err != nil {
		return !errors.Is(err, unix.ENOENT)
	}
	defer func() { _ = unix.Close(dirfd) }()
	var st unix.Stat_t
	err = unix.Fstatat(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	return !errors.Is(err, unix.ENOENT)
}

// rename renames oldRel to newRel below the directory (renameat: a link with the new name is replaced, not
// followed).
func (d *userDir) rename(oldRel, newRel string) error {
	ofd, obase, err := d.parent(oldRel)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(ofd) }()
	nfd, nbase, err := d.parent(newRel)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(nfd) }()
	if err := unix.Renameat(ofd, obase, nfd, nbase); err != nil {
		return &os.LinkError{Op: "rename", Old: oldRel, New: newRel, Err: err}
	}
	return nil
}

// signalUserProcess sends sig to pid only when the process is of the user uid (root reads the pid from a file of
// the user: the user could signal this process anyway). The pidfd keeps the process between the check and the
// signal.
func signalUserProcess(pid, uid int, sig syscall.Signal) error {
	return signalChecked(pid, sig, func() error {
		proc := "/proc/" + strconv.Itoa(pid)
		b, err := os.ReadFile(proc + "/status")
		if err != nil {
			// Without the status (for example in a sandbox): the owner of the directory is the effective uid,
			// or root for a process that is not dumpable; both are safe.
			var st unix.Stat_t
			if err := unix.Stat(proc, &st); err != nil {
				return err
			}
			if int(st.Uid) != uid {
				return fmt.Errorf("process %d is not of the user (uid %d)", pid, st.Uid)
			}
			return nil
		}
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "Uid:" {
				if f[1] == strconv.Itoa(uid) {
					return nil
				}
				return fmt.Errorf("process %d is not of the user (uid %s)", pid, f[1])
			}
		}
		return fmt.Errorf("process %d: no uid", pid)
	})
}

// signalUpProcess sends sig to pid only when the process is `magrathea up`: this binary with the argument up.
func signalUpProcess(pid int, sig syscall.Signal) error {
	return signalChecked(pid, sig, func() error {
		proc := "/proc/" + strconv.Itoa(pid)
		self, err1 := os.Readlink("/proc/self/exe")
		exe, err2 := os.Readlink(proc + "/exe")
		cmdline, err3 := os.ReadFile(proc + "/cmdline")
		if err := errors.Join(err1, err2, err3); err != nil {
			return err
		}
		args := bytes.Split(cmdline, []byte{0})
		if exe != self || len(args) < 2 || string(args[1]) != "up" {
			return fmt.Errorf("process %d is not magrathea up", pid)
		}
		return nil
	})
}

func signalChecked(pid int, sig syscall.Signal, check func() error) error {
	if pid <= 0 {
		return fmt.Errorf("pid %d", pid)
	}
	pfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("process %d: %w", pid, err)
	}
	defer func() { _ = unix.Close(pfd) }()
	if err := check(); err != nil {
		return err
	}
	return unix.PidfdSendSignal(pfd, sig, nil, 0)
}
