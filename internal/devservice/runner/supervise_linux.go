package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/internal/runstate"
	"google.golang.org/protobuf/proto"
)

// child is the process of one service.
type child struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	backends *backendServer // the supervisor end of the socket pair (plan 64 §4)
	done     chan struct{}
	sum      [32]byte // the files of the last Input that the process got
	backoff  time.Duration
	next     time.Time // the time of the next start after an exit
}

// Supervise runs one process (`magrathea services run`) for each service in the configuration directory, until ctx
// ends. It opens the key of each service and gives the process only its own configuration with its key (R-06 of plan
// 61). A new certificate or configuration goes to the running process (a reload); the process stops when the ports
// changed, and the supervisor starts it again (with a growing delay after a failure). No service runs while the user
// disconnected the device (ADR-0066).
func Supervise(ctx context.Context, o SuperviseOptions) error {
	poll := o.Poll
	if poll == 0 {
		poll = 2 * time.Second
	}
	var store *keystore.Store
	if o.WrapKey != nil {
		var err error
		if store, err = keystore.New(o.KeysDir, o.WrapKey); err != nil {
			return err
		}
	}
	keys := &devservice.Keys{Dir: o.KeysDir, Store: store}
	children := map[string]*child{}
	defer func() {
		for id, c := range children {
			stopChild(o.Log, id, c)
		}
	}()
	tick := time.NewTicker(poll)
	defer tick.Stop()
	// S-430 (SR-2026-12-18): the state of each proxy for the agent, which reports it.
	track := &runstate.Tracker{Dir: o.StatusDir}
	flushErr := ""
	for {
		want := serviceIDs(o.ConfigDir, time.Now())
		track.SetReason("")
		if disconnected(o.DataDir) {
			want = map[string]bool{}
			track.SetReason("the device is disconnected")
		}
		for id, c := range children {
			if !want[id] {
				stopChild(o.Log, id, c)
				delete(children, id)
				track.Gone(id)
			}
		}
		now := time.Now()
		for id := range want {
			c := children[id]
			if c == nil {
				c = &child{}
				children[id] = c
			}
			if c.cmd != nil {
				select {
				case <-c.done:
					code := c.cmd.ProcessState.ExitCode()
					o.Log.Warn("the proxy of a service stopped", "identity", id, "code", code)
					_ = c.stdin.Close()
					if c.backends != nil {
						_ = c.backends.conn.Close()
					}
					c.cmd = nil
					c.backoff = min(max(2*c.backoff, time.Second), time.Minute)
					if code == ExitRestart {
						c.backoff = 0 // other ports: at once
					} else {
						track.Exited(id, code, now)
					}
					c.next = now.Add(c.backoff)
				default:
				}
			}
			sum, err := filesSum(o.ConfigDir, id)
			if err != nil {
				continue // the generation changes, or the service left it
			}
			if c.cmd != nil && sum == c.sum {
				continue
			}
			if c.cmd == nil && now.Before(c.next) {
				continue
			}
			in, err := input(o.ConfigDir, id, keys)
			if err != nil {
				o.Log.Error("the configuration of a service", "identity", id, "error", err)
				c.next = now.Add(time.Minute)
				if c.cmd == nil {
					track.Failed(id, err, now)
				}
				continue
			}
			if c.cmd != nil {
				c.backends.ports.Store(&in.Ports)
				if err := json.NewEncoder(c.stdin).Encode(in); err != nil {
					o.Log.Warn("reload the proxy of a service", "identity", id, "error", err)
					continue
				}
				c.sum = sum
				o.Log.Info("the proxy of a service gets a new configuration", "identity", id)
				continue
			}
			if err := startChild(o, id, c, in); err != nil {
				o.Log.Error("start the proxy of a service", "identity", id, "error", err)
				c.backoff = min(max(2*c.backoff, time.Second), time.Minute)
				c.next = now.Add(c.backoff)
				track.Failed(id, err, now)
				continue
			}
			track.Started(id, now)
			c.sum = sum
		}
		if err := track.Flush(now); err != nil && err.Error() != flushErr {
			o.Log.Warn("the state of the proxies for the agent", "error", err)
			flushErr = err.Error()
		} else if err == nil {
			flushErr = ""
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// disconnected reports whether the user disconnected the device (ADR-0066); an error of the check stops the services
// (fail closed).
func disconnected(dataDir string) bool {
	if dataDir == "" {
		return false
	}
	_, err := os.Lstat(filepath.Join(dataDir, "disconnected"))
	return !errors.Is(err, fs.ErrNotExist)
}

// serviceIDs returns the services of the configuration directory (the files <identity ID>.svc) that are not at their
// end: at the end the proxy stops, also without a new generation and without a server node (plan 61 §9; S-444,
// SR-2026-12-19). A run file that does not read is left in: input reports its error.
func serviceIDs(dir string, now time.Time) map[string]bool {
	out := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), devservice.RunExt)
		if !ok || !devservice.ValidID(id) || !e.Type().IsRegular() {
			continue
		}
		if r, err := devservice.ReadRunFile(filepath.Join(dir, e.Name())); err == nil && r.EndMs != 0 &&
			r.EndMs <= now.UnixMilli() {
			continue
		}
		out[id] = true
	}
	return out
}

// filesSum is the hash of the files of a service in the generation (the run file, the certificate, the CA bundle) and
// of its table of the callers (plan 64 §6).
func filesSum(dir, id string) ([32]byte, error) {
	h := sha256.New()
	for _, f := range []string{id + devservice.RunExt, id + devservice.CertExt, "ca.crt"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return [32]byte{}, err
		}
		fmt.Fprintf(h, "%d:", len(b))
		h.Write(b)
	}
	t, err := identityTable(dir, id)
	if err != nil {
		return [32]byte{}, err
	}
	st, err := os.ReadFile(filepath.Join(dir, id+devservice.StatementExt)) // plan 71 §3: a new statement is a reload
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return [32]byte{}, err
	}
	fmt.Fprintf(h, "%d:", len(st))
	h.Write(st)
	b, _ := json.Marshal(t)
	fmt.Fprintf(h, "%d:", len(b))
	h.Write(b)
	return [32]byte(h.Sum(nil)), nil
}

// identityTable returns the table of the callers of a service in the generation (nil: none).
func identityTable(dir, id string) (*callertable.IdentityTable, error) {
	all, err := devservice.ReadIdentities(filepath.Join(dir, devservice.IdentitiesFile))
	if err != nil {
		return nil, err
	}
	return all[id], nil
}

// input makes the Input of a service: the run file, the certificate and the CA bundle of the generation, and the key.
func input(dir, id string, keys *devservice.Keys) (*Input, error) {
	r, err := devservice.ReadRunFile(filepath.Join(dir, id+devservice.RunExt))
	if err != nil {
		return nil, err
	}
	if r.IdentityID != id {
		return nil, fmt.Errorf("the run file of %s is of %s", id, r.IdentityID)
	}
	crt, err := os.ReadFile(filepath.Join(dir, id+devservice.CertExt))
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	key, err := keys.Read(id)
	if err != nil {
		return nil, fmt.Errorf("the key: %w", err)
	}
	y, lighthouses, err := overlayproxy.NebulaYAML(r.NebulaConfig, ca, crt, key)
	if err != nil {
		return nil, err
	}
	in := &Input{YAML: y, Ports: r.Ports}
	if in.Identity, err = identityTable(dir, id); err != nil {
		return nil, err
	}
	if in.Signed, err = signedInput(dir, id, r, keys); err != nil {
		return nil, err
	}
	for _, l := range lighthouses {
		in.Lighthouses = append(in.Lighthouses, l.String())
	}
	return in, nil
}

// signedInput returns the signed identity of a service (plan 71 §4; nil: the run file has none). The statement of the
// generation must have the signing key of the identity: the agent can write a new key before a new generation. A
// problem of the statement or its key does not stop the service: the header then has only the addresses.
func signedInput(dir, id string, r *devservice.RunFile, keys *devservice.Keys) (*Signed, error) {
	if r.SignedService == "" {
		return nil, nil
	}
	out := &Signed{Service: r.SignedService}
	raw, err := os.ReadFile(filepath.Join(dir, id+devservice.StatementExt))
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	s, st := &signv1.Signed{}, &signv1.ServiceIdKey{}
	key, err := keys.Signing(id)
	if err != nil || proto.Unmarshal(raw, s) != nil || proto.Unmarshal(s.GetBody(), st) != nil ||
		!key.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(st.GetSigningPubkey())) {
		return out, nil
	}
	out.Statement, out.Key, out.EndMs = raw, key.Seed(), st.GetNotAfterMs()
	return out, nil
}

func startChild(o SuperviseOptions, id string, c *child, in *Input) error {
	cmd := exec.Command(o.Exe, append([]string{"services", "run"}, o.RunArgs...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	// The process gets nothing of the environment of the unit: not the path of its credentials.
	cmd.Env = []string{}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	// Plan 64 §4: the socket pair for the backends on a unix socket (the descriptor backendFD of the child).
	conn, childEnd, err := socketPair()
	if err != nil {
		return err
	}
	cmd.ExtraFiles = []*os.File{childEnd}
	err = cmd.Start()
	_ = childEnd.Close()
	if err != nil {
		_ = conn.Close()
		return err
	}
	c.backends = &backendServer{conn: conn, check: o.unixCheck(), log: o.Log, id: id}
	c.backends.ports.Store(&in.Ports)
	go c.backends.serve()
	c.cmd, c.stdin, c.done = cmd, stdin, make(chan struct{})
	go func(cmd *exec.Cmd, done chan struct{}) { _ = cmd.Wait(); close(done) }(cmd, c.done)
	if err := json.NewEncoder(stdin).Encode(in); err != nil {
		stopChild(o.Log, id, c)
		c.cmd = nil
		return err
	}
	o.Log.Info("the proxy of a service starts", "identity", id, "pid", cmd.Process.Pid)
	return nil
}

func stopChild(l *slog.Logger, id string, c *child) {
	if c.cmd == nil {
		return
	}
	_ = c.stdin.Close()
	if c.backends != nil {
		_ = c.backends.conn.Close()
	}
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(10 * time.Second):
		_ = c.cmd.Process.Kill()
		<-c.done
	}
	l.Info("the proxy of a service stopped", "identity", id)
}
