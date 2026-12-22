package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scm2342/magrathea/internal/devservice"
	"golang.org/x/sys/unix"
)

// The backends on a unix socket (plan 64 §4, question 542, R-04): the proxy asks its supervisor through the inherited
// socket pair (the descriptor backendFD) for a connection to the backend of a port of its own service. The supervisor
// connects, checks the owner of the listener (SO_PEERCRED) against the recorded owner, and passes the descriptor
// (SCM_RIGHTS). A seccomp filter refuses each new unix socket in the proxy (DenyUnixSockets).

// backendFD is the descriptor of the socket pair in the process of a proxy (the first of ExtraFiles).
const backendFD = 3

// connectTimeout is the longest time of one connect of the supervisor (technical default).
const connectTimeout = 5 * time.Second

// backendRequest is a request of the proxy: a connection to the backend of the port.
type backendRequest struct {
	ID   uint64 `json:"id"`
	Port uint16 `json:"port"`
}

// backendReply is the answer of the supervisor; without an error it has the descriptor.
type backendReply struct {
	ID    uint64 `json:"id"`
	Error string `json:"error,omitempty"`
}

// connectUnix connects to a backend on a unix socket (the stored form unix:<uid>:<path>): the path checks of the
// agent again (the directories can change), then the connect, then the uid of the listener must be the recorded
// owner. It returns the descriptor of the connection.
func connectUnix(backend string, check func(path string, owner uint32) error) (*os.File, error) {
	u, err := devservice.ParseUnixBackend(backend)
	if err != nil {
		return nil, err
	}
	if err := check(u.Path, u.Owner); err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("unix", u.Path, connectTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	if cerr != nil {
		return nil, fmt.Errorf("the credentials of the listener of %s: %w", u.Path, cerr)
	}
	if cred.Uid != u.Owner {
		return nil, fmt.Errorf("%w: %s has the listener uid %d, not %d", devservice.ErrSocketOwner, u.Path, cred.Uid,
			u.Owner)
	}
	return c.(*net.UnixConn).File()
}

// backendServer is the supervisor end of the socket pair of one proxy.
type backendServer struct {
	conn  *net.UnixConn
	ports atomic.Pointer[[]devservice.Port] // the ports of the current input of the proxy
	check func(path string, owner uint32) error
	log   *slog.Logger
	id    string // the identity of the service (for the log)
}

// serve answers the requests of the proxy until the socket pair ends. A request for a port that is not a port of the
// service of the proxy, or not on a unix socket, gets an error.
func (s *backendServer) serve() {
	buf := make([]byte, 512)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			return
		}
		var req backendRequest
		if err := json.Unmarshal(buf[:n], &req); err != nil {
			s.log.Warn("a request of a proxy that does not read", "identity", s.id)
			return
		}
		var f *os.File
		err = errors.New("the port has no backend on a unix socket")
		if ports := s.ports.Load(); ports != nil {
			for _, p := range *ports {
				if p.Port == req.Port && devservice.IsUnix(p.Backend) {
					f, err = connectUnix(p.Backend, s.check)
				}
			}
		}
		rep := backendReply{ID: req.ID}
		var oob []byte
		if err != nil {
			s.log.Warn("no connection to the backend of a service", "identity", s.id, "port", req.Port, "error", err)
			rep.Error = err.Error()
		} else {
			oob = unix.UnixRights(int(f.Fd()))
		}
		b, _ := json.Marshal(rep)
		_, _, werr := s.conn.WriteMsgUnix(b, oob, nil)
		if f != nil {
			_ = f.Close()
		}
		if werr != nil {
			return
		}
	}
}

// backendClient is the proxy end of the socket pair.
type backendClient struct {
	mu   sync.Mutex
	conn *net.UnixConn
	next uint64
}

// Connect asks the supervisor for a connection to the backend of the port (one request at a time).
func (c *backendClient) Connect(ctx context.Context, port uint16) (net.Conn, error) {
	if c == nil || c.conn == nil {
		return nil, errors.New("no connection to the supervisor")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next++
	id := c.next
	req, _ := json.Marshal(backendRequest{ID: id, Port: port})
	deadline := time.Now().Add(2 * connectTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.conn.SetDeadline(deadline)
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()
	if _, err := c.conn.Write(req); err != nil {
		return nil, err
	}
	buf, oob := make([]byte, 4096), make([]byte, unix.CmsgSpace(4))
	for {
		n, oobn, _, _, err := c.conn.ReadMsgUnix(buf, oob)
		if err != nil {
			return nil, err
		}
		var fds []int
		if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range msgs {
				if r, err := unix.ParseUnixRights(&m); err == nil {
					fds = append(fds, r...)
				}
			}
		}
		var rep backendReply
		if err := json.Unmarshal(buf[:n], &rep); err != nil || rep.ID != id {
			for _, fd := range fds { // an old answer (a request that timed out)
				_ = unix.Close(fd)
			}
			if err != nil {
				return nil, err
			}
			continue
		}
		if rep.Error != "" || len(fds) != 1 {
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
			return nil, fmt.Errorf("the supervisor: %s", cmpOr(rep.Error, "no descriptor"))
		}
		f := os.NewFile(uintptr(fds[0]), "backend")
		conn, err := net.FileConn(f)
		_ = f.Close()
		return conn, err
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// socketPair makes the socket pair of a proxy: the end of the supervisor (a connection) and the end of the child (a
// file for ExtraFiles).
func socketPair() (*net.UnixConn, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	pf := os.NewFile(uintptr(fds[0]), "supervisor")
	c, err := net.FileConn(pf)
	_ = pf.Close()
	if err != nil {
		_ = unix.Close(fds[1])
		return nil, nil, err
	}
	return c.(*net.UnixConn), os.NewFile(uintptr(fds[1]), "proxy"), nil
}

// inheritedClient is the client of the socket pair that the supervisor gave the process (nil: none).
func inheritedClient() *backendClient {
	if _, err := unix.FcntlInt(backendFD, unix.F_GETFD, 0); err != nil {
		return nil
	}
	f := os.NewFile(backendFD, "backends")
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil
	}
	return &backendClient{conn: uc}
}
