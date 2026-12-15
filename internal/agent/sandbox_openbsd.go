package agent

import (
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// sandboxRead are the files and folders of the system that the agent reads (unveil "r"): the TLS roots, the
// resolver, the users and groups (os/user), and the time zones.
var sandboxRead = []string{"/etc/ssl", "/etc/resolv.conf", "/etc/hosts", "/etc/passwd", "/etc/group",
	"/etc/localtime", "/usr/share/zoneinfo"}

// Sandbox limits the agent of OpenBSD (plan 57 step g, question 481) with unveil and pledge, before it runs: it sees
// only its state folder, the folder of its socket (both rwc), the folder of the Nebula socket (rw: the socket and the
// status of the firewall), the join file and sandboxRead (r). The promises: the files of these folders (rpath wpath
// cpath fattr chown flock), the network (inet dns: the server nodes, the stub resolver, /metrics), the sockets
// (unix), and proc only for magrathea up (the agent stops its Nebula with a signal). No exec: the agent runs no
// program.
func Sandbox(opt Options, proc bool) error {
	type rule struct{ path, perm string }
	rules := []rule{{opt.Dir, "rwc"}}
	if opt.SocketPath != "" {
		rules = append(rules, rule{filepath.Dir(opt.SocketPath), "rwc"})
	}
	if opt.NebulaSocket != "" {
		rules = append(rules, rule{filepath.Dir(opt.NebulaSocket), "rw"})
	}
	if opt.JoinFile != "" {
		rules = append(rules, rule{opt.JoinFile, "r"})
	}
	for _, p := range sandboxRead {
		rules = append(rules, rule{p, "r"})
	}
	for _, r := range rules {
		if r.path == "" || r.path == "." {
			continue
		}
		// A missing file is no error (for example no join file); a missing folder above it is.
		if err := unix.Unveil(r.path, r.perm); err != nil && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("unveil %s: %w", r.path, err)
		}
	}
	if err := unix.UnveilBlock(); err != nil {
		return fmt.Errorf("unveil: %w", err)
	}
	promises := "stdio rpath wpath cpath fattr chown flock inet unix dns"
	if proc {
		promises += " proc"
	}
	if err := unix.PledgePromises(promises); err != nil {
		return fmt.Errorf("pledge: %w", err)
	}
	return nil
}
