package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

const sidecarUsage = `usage: magrathea-serviceid sidecar -listen <address> -backend unix:<path> -backend-uid <uid>
         -network <fingerprint> -service <name> -chain <file> [-health <address>] [-max-pending <n>]

sidecar listens on the TCP port that the Kubernetes Service sends to. For each connection, it reads the header of the
Magrathea proxy and verifies it (the TLV 0xE0 and the signature 0xE1). After all checks pass, it connects to the
backend on the unix socket, checks that the uid of the listener is -backend-uid, writes the header with the identity
(without 0xE1) and copies the data in both directions. Each other connection is closed: the log and the counters
have its reason code. The backend checks that the sender has the uid of the sidecar.

On the host of the proxy (a service of a device), the sidecar must listen on a loopback address: then a header must be
for this address and must come after the start of the sidecar.

The sidecar does not start when its own uid is the uid of the backend. It reads the chain file again each 10 seconds,
and after a refusal with bad-chain (at most once in 2 seconds); a chain that is not valid keeps the old chain.

Flags:
`

// The defaults of the sidecar.
const (
	// defaultMaxPending is the default limit of the connections that wait for their header.
	defaultMaxPending = 256
	// chainInterval is the time between two reads of the chain file.
	chainInterval = 10 * time.Second
	// chainRecheck is the shortest time between two reads of the chain file after a refusal with bad-chain (S-521).
	chainRecheck = 2 * time.Second
	// dialTimeout is the time limit of the connect to the backend.
	dialTimeout = 10 * time.Second
	// logBurst is the maximum number of log lines of one reason in logInterval.
	logBurst = 5
	// logInterval is the interval of the log limit.
	logInterval = time.Minute
)

// The results of a connection in the counters that are not reason codes of a header.
const (
	resultAccepted    = "accepted"            // the backend got the connection
	resultLimit       = "limit"               // too many connections wait for their header
	resultBackend     = "backend-unavailable" // the connect to the backend failed
	resultBackendUID  = "backend-uid"         // the listener of the backend has another uid
	resultChainRefuse = "chain-refused"       // a new chain file is not valid (not a connection)
)

// results are the results of the counters, in the order of the metrics.
var results = []string{resultAccepted, string(signed.ReasonBadHeader), string(signed.ReasonNoSignature),
	string(signed.ReasonBadSignature), string(signed.ReasonBadChain), string(signed.ReasonStatementExpired),
	string(signed.ReasonWrongNetwork), string(signed.ReasonWrongService), string(signed.ReasonClock),
	string(signed.ReasonSrcMismatch), string(signed.ReasonReplay), string(signed.ReasonWrongDestination),
	string(signed.ReasonBeforeStart), string(signed.ReasonOldReader), resultLimit,
	resultBackend, resultBackendUID, resultChainRefuse}

// sidecarConfig is the configuration of the sidecar (its flags).
type sidecarConfig struct {
	Backend    string // unix:<absolute path>
	BackendUID int    // the uid of the listener of the backend
	Network    string // the pinned network fingerprint
	Service    string // the field service: <service>.<namespace>.<cluster>
	ChainFile  string
	MaxPending int
	// Prefixes are the permitted source prefixes of the policy (no flag: the sidecar in the pod has no NAT).
	Prefixes []netip.Prefix
	// Destinations and Start are the checks for a proxy on the same host (onHost; no flag).
	Destinations []netip.AddrPort
	Start        time.Time
	// testAnchor permits the test network (only in the tests of this package).
	testAnchor bool
}

// onHost sets the checks that a proxy on the same host needs (S-613), when the sidecar listens on a loopback address:
// all processes of a host have the same source address, so the header must be for this address and after now, the time
// after the start of the listener. In a pod, the sidecar listens on the address of the pod: no change.
func (c *sidecarConfig) onHost(listen net.Addr, now time.Time) {
	if a := addrPort(listen); a.Addr().IsLoopback() {
		c.Destinations, c.Start = []netip.AddrPort{a}, now
	}
}

// sidecar is the verifying sidecar.
type sidecar struct {
	backend    string // the path of the unix socket
	backendUID int
	chainFile  string
	v          *signed.Verifier
	log        *slog.Logger
	logs       *logLimit
	stats      *counters
	pending    chan struct{} // a place for each connection that waits for its header
	maxSource  int           // the places of one source address (S-534: a quarter of the places, at least 1)

	headerTimeout time.Duration
	chainInterval time.Duration

	recheck chan struct{} // a read of the chain file after a bad-chain (S-521)

	mu         sync.Mutex
	perSource  map[netip.Addr]int // the places of each source address
	lastChain  []byte             // the content of the chain file at the last read
	chainAt    time.Time          // the time of the last read after a bad-chain
	chainReads int                // the reads of the chain file (for the tests)
}

// newSidecar checks the configuration and returns the sidecar. ownUID is the uid of the process.
func newSidecar(cfg sidecarConfig, ownUID int, log *slog.Logger) (*sidecar, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("the sidecar runs only on Linux (the check of the peer credentials)")
	}
	path, ok := strings.CutPrefix(cfg.Backend, "unix:")
	if !ok || !filepath.IsAbs(path) || len(path) > 107 {
		return nil, fmt.Errorf("-backend %q: must be unix:<absolute path> (at most 107 bytes); the backend gets "+
			"the identity only on a unix socket", cfg.Backend)
	}
	if cfg.BackendUID < 0 {
		return nil, errors.New("-backend-uid: the uid of the backend (a number) is necessary")
	}
	if cfg.BackendUID == ownUID {
		return nil, fmt.Errorf("the sidecar and the backend have the same uid %d: the backend can not tell the "+
			"sidecar from itself. Give the sidecar another uid (securityContext.runAsUser)", ownUID)
	}
	if cfg.MaxPending < 1 {
		return nil, errors.New("-max-pending: at least 1")
	}
	if cfg.ChainFile == "" {
		return nil, errors.New("-chain: the chain file is necessary")
	}
	chain, err := readChain(cfg.ChainFile)
	if err != nil {
		return nil, err
	}
	v, err := signed.New(signed.Policy{Network: cfg.Network, Service: cfg.Service, Chain: chain,
		Prefixes: cfg.Prefixes, Destinations: cfg.Destinations, Start: cfg.Start, TestAnchor: cfg.testAnchor})
	if err != nil {
		return nil, err
	}
	return &sidecar{backend: path, backendUID: cfg.BackendUID, chainFile: cfg.ChainFile, v: v, log: log,
		logs: newLogLimit(time.Now), stats: newCounters(), pending: make(chan struct{}, cfg.MaxPending),
		maxSource: max(1, cfg.MaxPending/4), perSource: map[netip.Addr]int{},
		headerTimeout: serviceid.HeaderTimeout, chainInterval: chainInterval, lastChain: chain,
		recheck: make(chan struct{}, 1)}, nil
}

// readChain reads the chain file (at most signed.MaxChain bytes).
func readChain(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the chain file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, signed.MaxChain+1))
	if err != nil {
		return nil, fmt.Errorf("the chain file: %w", err)
	}
	if len(b) > signed.MaxChain {
		return nil, fmt.Errorf("the chain file has more than %d bytes", signed.MaxChain)
	}
	return b, nil
}

// serve accepts the connections of ln until ctx ends, and reads the chain file again when it changes.
func (s *sidecar) serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go s.watchChain(ctx)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				s.logf(resultLimit, "accept", "error", err)
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return err
		}
		src := addrPort(c.RemoteAddr()).Addr()
		if !s.takeSource(src) {
			s.stats.add(resultLimit)
			s.logf(resultLimit, "refused: too many connections of this source wait for their header", "remote",
				c.RemoteAddr().String(), "limit", s.maxSource)
			_ = c.Close() // after the counter
			continue
		}
		select {
		case s.pending <- struct{}{}:
			go s.handle(c)
		default:
			s.freeSource(src)
			s.stats.add(resultLimit)
			s.logf(resultLimit, "refused: too many connections wait for their header", "remote", c.RemoteAddr().String(),
				"limit", cap(s.pending))
			_ = c.Close() // after the counter
		}
	}
}

// takeSource takes a place of the source address src; false: the source has maxSource places (S-534: one source can
// not take all places of -max-pending).
func (s *sidecar) takeSource(src netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perSource[src] >= s.maxSource {
		return false
	}
	s.perSource[src]++
	return true
}

// freeSource gives a place of the source address src back.
func (s *sidecar) freeSource(src netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perSource[src] <= 1 {
		delete(s.perSource, src)
		return
	}
	s.perSource[src]--
}

// handle verifies the header of one connection and connects it to the backend. It frees its place in pending after
// the header.
func (s *sidecar) handle(c net.Conn) {
	remote := addrPort(c.RemoteAddr())
	_ = c.SetReadDeadline(time.Now().Add(s.headerTimeout))
	id, err := s.v.ReadHeader(c, remote)
	<-s.pending
	s.freeSource(remote.Addr())
	if err != nil {
		// The counter and the log first, then the close: a caller that sees the close sees the counter.
		defer c.Close()
		r := signed.ReasonOf(err)
		s.stats.add(string(r))
		if r == signed.ReasonBadChain {
			s.chainKick() // the kubelet can have a newer chain file than the last read
		}
		args := []any{"reason", string(r), "remote", remote.String(), "error", err.Error()}
		var e *signed.Error
		if errors.As(err, &e) {
			switch e.Reason {
			case signed.ReasonClock:
				args = append(args, "skew", e.Skew.String())
			case signed.ReasonSrcMismatch:
				args = append(args, "signed_src", e.Signed.String())
			}
		}
		s.logf(string(r), "refused", args...)
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	b, err := s.dialBackend()
	if err != nil {
		defer c.Close()
		kind := resultBackend
		if errors.Is(err, errBackendUID) {
			kind = resultBackendUID
		}
		s.stats.add(kind)
		s.logf(kind, "the backend", "remote", remote.String(), "error", err.Error())
		return
	}
	h, err := serviceid.Header(id.Source, id.Destination, id) // the verifier gives the version 1 (plan 74 step c)
	if err == nil {
		_ = b.SetWriteDeadline(time.Now().Add(dialTimeout))
		_, err = b.Write(h)
		_ = b.SetWriteDeadline(time.Time{})
	}
	if err != nil {
		defer c.Close()
		_ = b.Close()
		s.stats.add(resultBackend)
		s.logf(resultBackend, "the backend: the header", "remote", remote.String(), "error", err.Error())
		return
	}
	s.stats.add(resultAccepted)
	pipe(c, b)
}

// errBackendUID is the error of a listener of the backend with another uid.
var errBackendUID = errors.New("the listener of the backend has another uid")

// dialBackend connects to the backend and checks the uid of its listener.
func (s *sidecar) dialBackend() (*net.UnixConn, error) {
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.Dial("unix", s.backend)
	if err != nil {
		return nil, err
	}
	b := c.(*net.UnixConn)
	uid, err := serviceid.PeerUID(b)
	if err != nil {
		_ = b.Close()
		return nil, fmt.Errorf("the peer credentials: %w", err)
	}
	if uid != s.backendUID {
		_ = b.Close()
		return nil, fmt.Errorf("%w: %d, not %d", errBackendUID, uid, s.backendUID)
	}
	return b, nil
}

// pipe copies the data in both directions until both directions end.
func pipe(a net.Conn, b *net.UnixConn) {
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(b, a)
		_ = b.CloseWrite()
		done <- struct{}{}
	}()
	_, _ = io.Copy(a, b)
	if tc, ok := a.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	<-done
	_ = a.Close()
	_ = b.Close()
}

func addrPort(a net.Addr) netip.AddrPort {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort()
	}
	return netip.AddrPort{}
}

// chainKick asks watchChain to read the chain file now (S-521: after a bad-chain).
func (s *sidecar) chainKick() {
	select {
	case s.recheck <- struct{}{}:
	default:
	}
}

// watchChain reads the chain file each chainInterval, and after a bad-chain at most once in chainRecheck, and gives a
// changed chain to the verifier.
func (s *sidecar) watchChain(ctx context.Context) {
	t := time.NewTicker(s.chainInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.reloadChain()
		case <-s.recheck:
			s.mu.Lock()
			due := time.Since(s.chainAt) >= chainRecheck
			if due {
				s.chainAt = time.Now()
			}
			s.mu.Unlock()
			if due {
				s.reloadChain()
			}
		}
	}
}

// reloadChain reads the chain file and gives it to the verifier when it changed. A chain that is not valid keeps the
// old chain.
func (s *sidecar) reloadChain() {
	b, err := readChain(s.chainFile)
	if err != nil {
		s.logf(resultChainRefuse, "the chain file can not be read; the sidecar keeps the old chain", "error", err.Error())
		return
	}
	s.mu.Lock()
	s.chainReads++
	same := bytes.Equal(b, s.lastChain)
	s.lastChain = b
	s.mu.Unlock()
	if same {
		return
	}
	if err := s.v.SetChain(b); err != nil {
		s.stats.add(resultChainRefuse)
		s.log.Error("the new chain is not valid; the sidecar keeps the old chain", "reason",
			string(signed.ReasonOf(err)), "error", err.Error())
		return
	}
	s.log.Info("the chain changed", "file", s.chainFile)
}

// logf writes a log line of the kind key with the log limit.
func (s *sidecar) logf(key, msg string, args ...any) {
	ok, left := s.logs.allow(key)
	if !ok {
		return
	}
	if left > 0 {
		args = append(args, "not_logged", left)
	}
	s.log.Warn(msg, args...)
}

// healthHandler is the handler of the health port: /healthz for the probes of the kubelet, /metrics for the counters.
func (s *sidecar) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = io.WriteString(w, "# HELP magrathea_serviceid_connections_total The connections of the sidecar by result "+
			"(accepted, a reason code, or an error of the backend).\n# TYPE magrathea_serviceid_connections_total counter\n")
		for _, r := range results {
			fmt.Fprintf(w, "magrathea_serviceid_connections_total{result=%q} %d\n", r, s.stats.get(r))
		}
	})
	return mux
}

// counters are the counters of the results.
type counters struct {
	mu sync.Mutex
	n  map[string]uint64
}

func newCounters() *counters { return &counters{n: map[string]uint64{}} }

func (c *counters) add(r string) {
	c.mu.Lock()
	c.n[r]++
	c.mu.Unlock()
}

func (c *counters) get(r string) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[r]
}

// logLimit permits at most logBurst log lines of each kind in logInterval.
type logLimit struct {
	now func() time.Time
	mu  sync.Mutex
	k   map[string]*logWindow
}

type logWindow struct {
	start time.Time
	n     int // the lines in the window
	left  int // the lines that were not logged
}

func newLogLimit(now func() time.Time) *logLimit {
	return &logLimit{now: now, k: map[string]*logWindow{}}
}

// allow reports whether a line of the kind key can go into the log, and the number of the lines of that kind that
// were not logged before it.
func (l *logLimit) allow(key string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w := l.k[key]
	if w == nil || now.Sub(w.start) >= logInterval {
		left := 0
		if w != nil {
			left = w.left
		}
		l.k[key] = &logWindow{start: now, n: 1}
		return true, left
	}
	if w.n >= logBurst {
		w.left++
		return false, 0
	}
	w.n++
	return true, 0
}

// runSidecar is the command sidecar.
func runSidecar(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("sidecar", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, sidecarUsage); fs.PrintDefaults() }
	listen := fs.String("listen", "", "the TCP `address` that the Service sends to (the targetPort), for example :8080")
	backend := fs.String("backend", "", "the unix socket of the backend: unix:<absolute `path`>")
	backendUID := fs.Int("backend-uid", -1, "the `uid` of the backend: the sidecar writes only to a listener of this uid")
	network := fs.String("network", "",
		"the network `fingerprint` (64 hex digits; literal in the pod template, not from a ConfigMap)")
	service := fs.String("service", "", "the field service: `<service>.<namespace>.<cluster>` (Kubernetes) or <service>.<device> (a device service)")
	chain := fs.String("chain", "", "the chain `file` (the key chain of the ConfigMap magrathea-identity, as a volume)")
	health := fs.String("health", "", "the `address` of the health port: /healthz and /metrics (empty: none)")
	maxPending := fs.Int("max-pending", defaultMaxPending,
		"the maximum `number` of connections that wait for their header (one source address: a quarter of them)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "magrathea-serviceid sidecar: unexpected arguments %q\n", fs.Args())
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	if *listen == "" {
		fmt.Fprintln(stderr, "magrathea-serviceid sidecar: -listen: the TCP address is necessary")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := net.Listen("tcp", *listen) // before the policy: the start is the time after it
	if err != nil {
		fmt.Fprintf(stderr, "magrathea-serviceid sidecar: %v\n", err)
		return 1
	}
	defer ln.Close()
	cfg := sidecarConfig{Backend: *backend, BackendUID: *backendUID, Network: *network, Service: *service,
		ChainFile: *chain, MaxPending: *maxPending}
	cfg.onHost(ln.Addr(), time.Now())
	s, err := newSidecar(cfg, os.Getuid(), log)
	if err != nil {
		fmt.Fprintf(stderr, "magrathea-serviceid sidecar: %v\n", err)
		return 2
	}
	if *health != "" {
		hl, err := net.Listen("tcp", *health)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea-serviceid sidecar: the health port: %v\n", err)
			return 1
		}
		srv := &http.Server{Handler: s.healthHandler(), ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(hl) }()
		defer srv.Close()
	}
	log.Info("the sidecar listens", "listen", ln.Addr().String(), "backend", *backend, "backend_uid",
		strconv.Itoa(*backendUID), "service", *service, "version", Version)
	if err := s.serve(ctx, ln); err != nil {
		fmt.Fprintf(stderr, "magrathea-serviceid sidecar: %v\n", err)
		return 1
	}
	return 0
}
