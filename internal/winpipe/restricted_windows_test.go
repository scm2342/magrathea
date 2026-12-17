package winpipe

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// withoutElevation returns an impersonation token of the user of the test in which the group Administrators is
// "deny only": the token of an administrator without "Run as administrator" (UAC), or of a normal user.
func withoutElevation(t *testing.T) windows.Token {
	t.Helper()
	var p windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY, &p); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	disable := windows.SIDAndAttributes{Sid: ba}
	var r windows.Token
	if ok, _, err := procCreateRestrictedToken.Call(uintptr(p), 0, 1, uintptr(unsafe.Pointer(&disable)), 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&r))); ok == 0 {
		t.Fatalf("CreateRestrictedToken: %v", err)
	}
	defer r.Close()
	var imp windows.Token
	if err := windows.DuplicateTokenEx(r, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		t.Fatal(err)
	}
	return imp
}

// TestClientWithoutElevation (S-402, ADR-0088, Windows level A): a client with a token without elevation (the user
// who joined, without "Run as administrator") opens the pipe of the user who joined with the access of a client
// (S-382), and the agent sees its SID and no administrator. The same user with elevation is an administrator
// (TestPipe).
func TestClientWithoutElevation(t *testing.T) {
	me, _, err := TokenUser(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatal(err)
	}
	imp := withoutElevation(t)
	defer imp.Close()
	if sid, admin, err := TokenUser(imp); err != nil || sid != me || admin {
		t.Fatalf("the restricted token: %s, administrator %v, %v", sid, admin, err)
	}
	path := t.TempDir() + `\agent.sock`
	l, err := Listen(path, me) // the pipe after the join of this user
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type got struct {
		sid   string
		admin bool
		err   error
	}
	ch := make(chan got, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			ch <- got{err: err}
			return
		}
		defer c.Close()
		if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
			ch <- got{err: err}
			return
		}
		sid, adm, err := Client(c)
		ch <- got{sid, adm, err}
	}()
	// The dial on a thread with the restricted token: CreateFile uses the token of the thread.
	type dial struct {
		c   net.Conn
		err error
	}
	dialed := make(chan dial, 1)
	go func() {
		runtime.LockOSThread()
		if err := windows.SetThreadToken(nil, imp); err != nil {
			runtime.UnlockOSThread()
			dialed <- dial{err: err}
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := Dial(ctx, path)
		if rerr := windows.RevertToSelf(); rerr != nil {
			dialed <- dial{c, rerr} // the thread stays locked: Go ends it
			return
		}
		runtime.UnlockOSThread()
		dialed <- dial{c, err}
	}()
	d := <-dialed
	if d.err != nil {
		t.Fatalf("the dial without elevation: %v", d.err)
	}
	defer d.c.Close()
	if _, err := fmt.Fprintln(d.c, "hello"); err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil || r.sid != me || r.admin {
		t.Fatalf("the agent sees %+v; want %s, no administrator", r, me)
	}
}
