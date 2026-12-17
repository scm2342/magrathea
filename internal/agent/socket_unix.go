//go:build !windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"

	"github.com/scm2342/magrathea/internal/polkit"
)

// listenSocket makes the Unix socket at path: the mode 0660 and the group group (ADR-0069: with polkit 0666, and the
// check of each call decides).
func (a *Agent) listenSocket(ctx context.Context, path, group string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	a.probePolkit(ctx)
	mode := os.FileMode(socketModeGroupOnly)
	if a.authz.pk != nil {
		mode = socketModeOpen
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			l.Close()
			return nil, err
		}
		gid, _ := strconv.Atoi(g.Gid)
		// On macOS the socket has the group of its folder (the supervisor makes the folder with the group admin), and
		// a process may only chown to its own groups (plan 51).
		if groupIs(path, gid) {
			gid = -1
		}
		if err := os.Chown(path, -1, gid); err != nil {
			l.Close()
			return nil, fmt.Errorf("agent: socket group %s: %w", group, err)
		}
	}
	if pc, ok := a.authz.pk.(*polkit.Checker); ok {
		// P-15: the kept answers end when the authorizations of polkit change.
		if ch, err := pc.Changed(ctx); err == nil {
			go func() {
				for range ch {
					a.authz.clearCache()
				}
			}()
		} else {
			a.log.Warn("polkit: no signal Changed; the kept answers end after their time", "error", err)
		}
	}
	return l, nil
}

// connContext is the caller of a connection: the kernel gives its process and user at the accept (SO_PEERCRED).
func (a *Agent) connContext(ctx context.Context, c net.Conn) context.Context {
	pid, uid, err := peerCred(c)
	if err != nil {
		return context.WithValue(ctx, peerKey{}, "")
	}
	name := "uid:" + strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		name = u.Username
	}
	// P-04: the process of the connection, once at the accept (its start time: 0 when /proc hides it).
	start, puid, err := a.authz.procStart(pid)
	if err != nil || puid != uid {
		start = 0
	}
	u := unixUser(uid)
	return context.WithValue(withPeer(ctx, name, u), callerKey{}, caller{localUser: u, pid: pid, start: start})
}

// callerContext: on Unix the caller is in the context of the connection already.
func (a *Agent) callerContext(ctx context.Context) context.Context { return ctx }

// serveOn serves the socket until ctx ends, with the limit of connections of each user (S-80).
func (a *Agent) serveOn(_ context.Context, srv *http.Server, l net.Listener, _ string) error {
	if err := srv.Serve(newUIDLimitListener(l, connLimitPerUID)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
