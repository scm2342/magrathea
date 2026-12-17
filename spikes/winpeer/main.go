//go:build windows

// Spike winpeer (plan 52 step c, plans/spikes/windows-peer.md): can the agent, as a virtual service account, find
// the user of a peer of its socket? A service as NT SERVICE\WinPeer serves two AF_UNIX sockets and a named pipe and
// reports for each connection: the PID of the peer (SIO_AF_UNIX_GETPEERPID), whether OpenProcess and OpenProcessToken
// of that process succeed, and the user and the elevation of the token; for the pipe the token of
// ImpersonateNamedPipeClient. admin.sock permits only SYSTEM and Administrators; user.sock also the account "user".
// Throwaway code.
package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	dir                 = `C:\winpeer`
	pipeName            = `\\.\pipe\winpeer`
	sioAFUnixGetPeerPID = 0x58000100 // _WSAIOR(IOC_VENDOR, 256)
)

var (
	advapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	kernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procImpersonateNamedPipe  = advapi32.NewProc("ImpersonateNamedPipeClient")
	procGetNamedPipeClientPID = kernel32.NewProc("GetNamedPipeClientProcessId")
	logFile                   *os.File
)

func logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if logFile != nil {
		fmt.Fprintln(logFile, line)
	}
	fmt.Println(line)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: winpeer service|serve|client unix <path>|client pipe")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "service":
		if err := svc.Run("WinPeer", handler{}); err != nil {
			os.Exit(1)
		}
	case "serve":
		serve()
		select {}
	case "client":
		client(os.Args[2:])
	}
}

type handler struct{}

func (handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	go serve()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range r {
		if c.Cmd == svc.Stop || c.Cmd == svc.Shutdown {
			break
		}
	}
	s <- svc.Status{State: svc.StopPending}
	return false, 0
}

func serve() {
	var err error
	logFile, err = os.OpenFile(dir+`\log.txt`, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Println("log:", err)
	}
	self, _ := describe(windows.GetCurrentProcessToken())
	logf("server: %s", self)
	userSID, _, _, err := windows.LookupSID("", "user")
	if err != nil {
		logf("lookup user: %v", err)
		return
	}
	logf("server: the SID of user is %s", userSID)
	listen(dir+`\admin.sock`, "D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	listen(dir+`\user.sock`, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;"+userSID.String()+")")
	go pipe("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;" + userSID.String() + ")")
}

// listen serves an AF_UNIX socket with the DACL of the SDDL on the socket file.
func listen(path, sddl string) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		logf("listen %s: %v", path, err)
		return
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		logf("sddl: %v", err)
		return
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		logf("dacl: %v", err)
		return
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	logf("set the DACL of %s: %v", path, err)
	if got, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); err == nil {
		logf("the DACL of %s: %s", path, got.String())
	} else {
		logf("read the DACL of %s: %v", path, err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				logf("accept %s: %v", path, err)
				return
			}
			go func() {
				defer c.Close()
				line := "unix " + path + ": " + peerUnix(c)
				logf("%s", line)
				fmt.Fprintln(c, line)
			}()
		}
	}()
}

func peerUnix(c net.Conn) string {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return "syscallconn: " + err.Error()
	}
	var pid, n uint32
	var ierr error
	if err := raw.Control(func(fd uintptr) {
		ierr = windows.WSAIoctl(windows.Handle(fd), sioAFUnixGetPeerPID, nil, 0, (*byte)(unsafe.Pointer(&pid)), 4, &n,
			nil, 0)
	}); err != nil {
		return "control: " + err.Error()
	}
	if ierr != nil {
		return "SIO_AF_UNIX_GETPEERPID: " + ierr.Error()
	}
	return fmt.Sprintf("pid %d; %s", pid, processUser(pid))
}

func processUser(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "OpenProcess: " + err.Error()
	}
	defer windows.CloseHandle(h)
	var t windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &t); err != nil {
		return "OpenProcess ok; OpenProcessToken: " + err.Error()
	}
	defer t.Close()
	d, err := describe(t)
	if err != nil {
		return "token: " + err.Error()
	}
	return "OpenProcess ok; OpenProcessToken ok; " + d
}

// describe gives the user, the elevation and the group Administrators of a token.
func describe(t windows.Token) (string, error) {
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	name, domain, _, _ := u.User.Sid.LookupAccount("")
	ba, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	baState := "absent"
	if gs, err := t.GetTokenGroups(); err == nil {
		for _, g := range gs.AllGroups() {
			if g.Sid.Equals(ba) {
				switch {
				case g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0:
					baState = "deny-only"
				case g.Attributes&windows.SE_GROUP_ENABLED != 0:
					baState = "enabled"
				default:
					baState = fmt.Sprintf("attributes %#x", g.Attributes)
				}
			}
		}
	} else {
		baState = "groups: " + err.Error()
	}
	return fmt.Sprintf("user %s\\%s (%s), elevated %v, Administrators %s", domain, name, u.User.Sid, t.IsElevated(),
		baState), nil
}

// pipe serves the named pipe: the token of the client through impersonation (no access to its process).
func pipe(sddl string) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		logf("pipe sddl: %v", err)
		return
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(pipeName)
	for {
		h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, windows.PIPE_UNLIMITED_INSTANCES,
			4096, 4096, 0, sa)
		if err != nil {
			logf("CreateNamedPipe: %v", err)
			return
		}
		if err := windows.ConnectNamedPipe(h, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
			logf("ConnectNamedPipe: %v", err)
			windows.CloseHandle(h)
			continue
		}
		// Windows permits the impersonation only after a read from the pipe.
		var one [1]byte
		var got uint32
		if err := windows.ReadFile(h, one[:], &got, nil); err != nil {
			logf("pipe read: %v", err)
		}
		line := "pipe: " + peerPipe(h)
		logf("%s", line)
		var n uint32
		_ = windows.WriteFile(h, []byte(line+"\n"), &n, nil)
		_ = windows.FlushFileBuffers(h)
		_ = windows.DisconnectNamedPipe(h)
		windows.CloseHandle(h)
	}
}

func peerPipe(h windows.Handle) string {
	var pid uint32
	r, _, e := procGetNamedPipeClientPID.Call(uintptr(h), uintptr(unsafe.Pointer(&pid)))
	out := fmt.Sprintf("pid %d", pid)
	if r == 0 {
		out = "GetNamedPipeClientProcessId: " + e.Error()
	}
	out += "; process: " + processUser(pid)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, e := procImpersonateNamedPipe.Call(uintptr(h)); r == 0 {
		return out + "; ImpersonateNamedPipeClient: " + e.Error()
	}
	var t windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &t)
	_ = windows.RevertToSelf()
	if err != nil {
		return out + "; OpenThreadToken: " + err.Error()
	}
	defer t.Close()
	d, err := describe(t)
	if err != nil {
		return out + "; impersonation token: " + err.Error()
	}
	return out + "; impersonation: " + d
}

func client(args []string) {
	var line string
	var err error
	switch {
	case len(args) == 2 && args[0] == "unix":
		var c net.Conn
		if c, err = net.DialTimeout("unix", args[1], 5*time.Second); err == nil {
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			line, err = bufio.NewReader(c).ReadString('\n')
			c.Close()
		}
	case len(args) == 1 && args[0] == "pipe":
		var f *os.File
		if f, err = os.OpenFile(pipeName, os.O_RDWR, 0); err == nil {
			_, _ = f.Write([]byte("x"))
			line, err = bufio.NewReader(f).ReadString('\n')
			f.Close()
		}
	default:
		err = fmt.Errorf("client unix <path> | client pipe")
	}
	t := windows.GetCurrentProcessToken()
	me, _ := describe(t)
	fmt.Printf("client %s (%s): %s %v\n", strings.Join(args, " "), me, strings.TrimSpace(line), err)
}
