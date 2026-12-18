package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/winpipe"
	"golang.org/x/sys/windows"
)

// listenSocket makes the named pipe of the agent (ADR-0088): its DACL permits SYSTEM, the Administrators and the user
// who joined. Windows has no groups of the socket.
func (a *Agent) listenSocket(_ context.Context, path, _ string) (net.Listener, error) {
	return winpipe.Listen(path, a.joinedSID())
}

// joinedSID is the user who joined the host (empty: none yet).
func (a *Agent) joinedSID() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.state == nil {
		return ""
	}
	return a.state.JoinedBy
}

// pipePeer is the user of a pipe connection. Windows permits the impersonation only after the agent read data from
// the connection: the agent reads it at the first request (callerContext), once for each connection.
type pipePeer struct {
	c    net.Conn
	once sync.Once
	u    localUser
	name string
	err  error
}

type pipePeerKey struct{}

// connContext keeps the connection for callerContext.
func (a *Agent) connContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, pipePeerKey{}, &pipePeer{c: unwrapConn(c)})
}

// callerContext adds the caller of a request: the SID and the elevation from the token of the client. Without them
// the request has no caller, and the agent refuses it.
func (a *Agent) callerContext(ctx context.Context) context.Context {
	p, ok := ctx.Value(pipePeerKey{}).(*pipePeer)
	if !ok {
		return ctx
	}
	p.once.Do(func() {
		sid, admin, err := winpipe.Client(p.c)
		if err != nil {
			p.err = err
			return
		}
		p.u, p.name = localUser{id: sid, admin: admin}, sid
		if s, err := windows.StringToSid(sid); err == nil {
			if account, domain, _, err := s.LookupAccount(""); err == nil {
				p.name = domain + `\` + account
			}
		}
	})
	if p.err != nil {
		a.log.Warn("agent socket: the user of a client is not known", "error", p.err)
		return ctx
	}
	return context.WithValue(withPeer(ctx, p.name, p.u), callerKey{}, caller{localUser: p.u})
}

// serveOn serves the pipe until ctx ends. The DACL of a pipe is fixed: when the user who joined changes (the join,
// "Forget network"), the agent makes the pipe again with the new DACL. The open connections stay.
func (a *Agent) serveOn(ctx context.Context, srv *http.Server, l net.Listener, path string) error {
	go a.serveAdminPipe(ctx, srv, path)
	joined := a.joinedSID()
	for {
		done := make(chan error, 1)
		go func(l net.Listener) { done <- srv.Serve(newUIDLimitListener(l, connLimitPerUID)) }(l)
		tick := time.NewTicker(2 * time.Second)
		for changed := false; !changed; {
			select {
			case <-ctx.Done():
				tick.Stop()
				if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
					return err
				}
				return nil
			case err := <-done:
				tick.Stop()
				if errors.Is(err, http.ErrServerClosed) {
					return nil
				}
				return err
			case <-tick.C:
				changed = a.joinedSID() != joined
			}
		}
		tick.Stop()
		l.Close()
		<-done
		joined = a.joinedSID()
		for {
			var err error
			if l, err = winpipe.Listen(path, joined); err == nil {
				break
			}
			a.log.Error("agent socket: the pipe with the new user who joined (again in 2 s)", "error", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(2 * time.Second):
			}
		}
		a.log.Info("agent socket: the pipe permits the user who joined", "user", joined)
	}
}

// serveAdminPipe serves the second pipe of the agent until ctx ends (S-399, SR-2026-12-17): only SYSTEM and the
// Administrators can open it, and it has its own connection limit. A program of the user who joined can fill the
// limit of the usual pipe, but not the limit of this one. When another program has the name, the agent tries again
// every 10 s; the administrators then use the usual pipe.
func (a *Agent) serveAdminPipe(ctx context.Context, srv *http.Server, path string) {
	logged := false
	for {
		l, err := winpipe.ListenAdmin(path)
		if err == nil {
			a.log.Info("agent socket: the pipe of the administrators", "pipe", winpipe.AdminName(path))
			err = srv.Serve(newUIDLimitListener(l, connLimitPerUID))
			if errors.Is(err, http.ErrServerClosed) {
				return
			}
			logged = false
		}
		if !logged {
			a.log.Error("agent socket: the pipe of the administrators (again in 10 s)", "error", err)
			logged = true
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}
