package devservice

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// The backend on a unix socket (plan 64 §4, ADR-0095): it gets the identity of the caller (a backend signed:<address>
// gets the signed header, signed.go). The host
// gives it as unix:<path>; the file of the backends and the run file keep it with the uid of the owner of the socket
// as unix:<uid>:<path> (UnixBackend). The supervisor of the proxies connects to it and checks the owner at each
// connect.

// UnixPrefix is the prefix of a backend on a unix socket.
const UnixPrefix = "unix:"

// maxUnixPath is the longest path of a unix socket (sun_path of Linux, without the NUL).
const maxUnixPath = 107

// hiddenDirs are the directories that the unit magrathea-services can not see (ProtectHome=yes, PrivateTmp=yes): a
// socket below them does not exist for the supervisor (plan 64 §4).
var hiddenDirs = []string{"/home", "/root", "/run/user", "/tmp", "/var/tmp"}

// UnixBackend is a backend on a unix socket with the uid of the owner of its listener.
type UnixBackend struct {
	Path  string
	Owner uint32
}

// String is the stored form unix:<uid>:<path>.
func (u UnixBackend) String() string {
	return UnixPrefix + strconv.FormatUint(uint64(u.Owner), 10) + ":" + u.Path
}

// IsUnix reports whether a backend is on a unix socket (the form of the host or the stored form).
func IsUnix(backend string) bool { return strings.HasPrefix(backend, UnixPrefix) }

// ParseUnixBackend reads the stored form unix:<uid>:<path> and checks the text of the path (absolute, clean, not too
// long). The agent and the supervisor check the directories (CheckUnixDirs, with CheckUnixPath).
func ParseUnixBackend(s string) (UnixBackend, error) {
	rest, ok := strings.CutPrefix(s, UnixPrefix)
	if !ok {
		return UnixBackend{}, fmt.Errorf("backend %q: not unix:<uid>:<path>", s)
	}
	uid, path, ok := strings.Cut(rest, ":")
	n, err := strconv.ParseUint(uid, 10, 32)
	if !ok || err != nil || uid != strconv.FormatUint(n, 10) {
		return UnixBackend{}, fmt.Errorf("backend %q: not unix:<uid>:<path>", s)
	}
	if err := unixSyntax(path); err != nil {
		return UnixBackend{}, err
	}
	return UnixBackend{Path: path, Owner: uint32(n)}, nil
}

// HostUnixPath returns the path of the form of the host unix:<path>; ok is false for another backend.
func HostUnixPath(backend string) (string, bool) {
	path, ok := strings.CutPrefix(backend, UnixPrefix)
	if !ok || !strings.HasPrefix(path, "/") {
		return "", false
	}
	return path, true
}

// CheckUnixPath checks the text of the path of a unix socket: absolute, clean, not too long, and not below a
// directory that the unit magrathea-services can not see.
func CheckUnixPath(path string) error {
	if err := unixSyntax(path); err != nil {
		return err
	}
	for _, d := range hiddenDirs {
		if path == d || strings.HasPrefix(path, d+"/") {
			return fmt.Errorf("unix socket %q: the services can not see %s (use /run/<application>/magrathea.sock)",
				path, d)
		}
	}
	return nil
}

// unixSyntax checks the text of a path of a unix socket.
func unixSyntax(path string) error {
	switch {
	case !filepath.IsAbs(path) || filepath.Clean(path) != path:
		return fmt.Errorf("unix socket %q: the path must be absolute and clean", path)
	case len(path) > maxUnixPath:
		return fmt.Errorf("unix socket %q: the path has more than %d bytes", path, maxUnixPath)
	case strings.ContainsAny(path, "\x00\n"):
		return fmt.Errorf("unix socket %q: a control character in the path", path)
	}
	return nil
}

// ErrSocketOwner: the listener of a unix socket backend is not the recorded owner.
var ErrSocketOwner = errors.New("the listener of the socket is not the recorded owner")
