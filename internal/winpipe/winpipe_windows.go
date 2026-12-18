package winpipe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// Listen makes the pipe of the agent with the DACL of SDDL. The first instance fails when the name exists (another
// program made it first: a false agent); the pipe rejects remote clients.
func Listen(path, joined string) (net.Listener, error) {
	sddl, err := SDDL(joined)
	if err != nil {
		return nil, err
	}
	l, err := winio.ListenPipe(Name(path), &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		return nil, fmt.Errorf("winpipe: the pipe %s (another program can have it): %w", Name(path), err)
	}
	return l, nil
}

// ListenAdmin makes the second pipe of the agent (AdminName, S-399): only SYSTEM, the Administrators and the owner.
func ListenAdmin(path string) (net.Listener, error) {
	sddl, _ := SDDL("")
	l, err := winio.ListenPipe(AdminName(path), &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		return nil, fmt.Errorf("winpipe: the pipe %s (another program can have it): %w", AdminName(path), err)
	}
	return l, nil
}

// Dial connects to the pipe of the agent: first to the pipe of the administrators (S-399), else to the usual pipe.
func Dial(ctx context.Context, path string) (net.Conn, error) {
	var c net.Conn
	var err error
	for _, name := range dialOrder(path) {
		if c, err = dialPipe(ctx, name); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// dialPipe connects to one pipe of the agent and checks its owner (ADR-0088: no false agent of another user). The level
// of the impersonation is "identification": the agent reads the user and the groups of the client and can not act as
// the client (the default of go-winio is "anonymous": the agent then knows no user). The access is ClientAccess: the
// pipe gives the user who joined no more (S-382).
func dialPipe(ctx context.Context, name string) (net.Conn, error) {
	c, err := winio.DialPipeAccessImpLevel(ctx, name, ClientAccess, winio.PipeImpLevelIdentification)
	if err != nil {
		return nil, err
	}
	owner, err := pipeOwner(c)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("winpipe: the owner of %s: %w", name, err)
	}
	if !TrustedOwner(owner) {
		c.Close()
		return nil, fmt.Errorf("winpipe: %s belongs to %s, not to the agent: another program made it", name, owner)
	}
	return c, nil
}

type fder interface{ Fd() uintptr }

func pipeOwner(c net.Conn) (string, error) {
	f, ok := c.(fder)
	if !ok {
		return "", errors.New("not a pipe")
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	o, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	return o.String(), nil
}

// Client returns the user of the client of a pipe connection of Listen: its SID, and whether it is an administrator
// (SYSTEM, or the group Administrators enabled: an elevated token). Windows permits it only after the server read data
// from the connection (for the agent: the header of the request).
func Client(c net.Conn) (sid string, admin bool, err error) {
	f, ok := c.(fder)
	if !ok {
		return "", false, errors.New("winpipe: not a pipe connection")
	}
	type result struct {
		sid   string
		admin bool
		err   error
	}
	ch := make(chan result, 1)
	// A thread of its own: during the impersonation it has the token of the client. When RevertToSelf fails, the
	// goroutine ends with the thread locked, and Go ends the thread (no other code runs with that token).
	go func() {
		runtime.LockOSThread()
		if r, _, e := procImpersonateNamedPipeClient.Call(f.Fd()); r == 0 {
			runtime.UnlockOSThread()
			ch <- result{err: fmt.Errorf("winpipe: ImpersonateNamedPipeClient: %w", e)}
			return
		}
		var t windows.Token
		terr := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &t)
		if rerr := windows.RevertToSelf(); rerr != nil {
			if terr == nil {
				t.Close()
			}
			ch <- result{err: fmt.Errorf("winpipe: RevertToSelf: %w", rerr)}
			return
		}
		runtime.UnlockOSThread()
		if terr != nil {
			ch <- result{err: fmt.Errorf("winpipe: OpenThreadToken: %w", terr)}
			return
		}
		defer t.Close()
		s, a, err := TokenUser(t)
		ch <- result{s, a, err}
	}()
	r := <-ch
	return r.sid, r.admin, r.err
}

// TokenUser returns the SID of the user of a token, and whether it is an administrator (question 416): SYSTEM, or a
// member of Administrators with the group enabled (an elevated token; without elevation the group is "deny only").
func TokenUser(t windows.Token) (sid string, admin bool, err error) {
	u, err := t.GetTokenUser()
	if err != nil {
		return "", false, err
	}
	sid = u.User.Sid.String()
	if sid == SIDSystem {
		return sid, true, nil
	}
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return "", false, err
	}
	gs, err := t.GetTokenGroups()
	if err != nil {
		return "", false, err
	}
	for _, g := range gs.AllGroups() {
		if g.Sid.Equals(ba) && g.Attributes&windows.SE_GROUP_ENABLED != 0 &&
			g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
			return sid, true, nil
		}
	}
	return sid, false, nil
}
