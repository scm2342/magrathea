package server

// The request bodies before the authentication (S-589, S-590 of the assessment of 2026-12-27; plan 70 §3): a client
// without credentials must not use the memory of a node with slow or many requests, nor fill its journal.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// bodyTime is the longest time for the body of one request. It is not http.Server.ReadTimeout: with HTTP/1.1, that
	// deadline also ends a long-poll (the server reads in the background during the handler).
	bodyTime = 30 * time.Second
	// bodyWait is the longest wait of a request for its part of the budget; then HTTP 503, and the agent tries the next
	// node.
	bodyWait = 5 * time.Second
	// budgetAll and budgetSource are the bytes of all requests that are not authenticated yet, and of the ones of one
	// source (ratelimit.SourceKey): one source can not use the budget of the others. The part of a source has room for one
	// request of the largest size and many small ones; it takes more sources to fill the budget than to use all
	// connections (internal/cluster/limits.go; S-608).
	budgetAll    = 64 << 20
	budgetSource = 2 << 20
	// budgetWaiters is the largest number of requests that wait for the budget; a further one gets HTTP 503 at once.
	budgetWaiters = 256
	// requestCost is the part of the budget of each request, with its headers: its goroutine and its buffers.
	requestCost = 8 << 10
	// bodyChunk is the largest step of a read: a request reserves the budget only for the bytes that come, not for the
	// length that it claims.
	bodyChunk = 32 << 10

	// maxHeaderBytes is the limit of the headers of a request.
	maxHeaderBytes = 64 << 10
	// maxStreams are the parallel HTTP/2 requests of one connection; h2Buffer the bytes that a connection can send
	// before the server reads them (the smallest value of HTTP/2).
	maxStreams = 64
	h2Buffer   = 64 << 10

	// maxLogText is the longest text of a client in a log line; refusedLogEvery the time between two log lines about the
	// refused requests of one source.
	maxLogText      = 256
	refusedLogEvery = 10 * time.Second
)

// LimitHTTP sets the limits of the API listener that the handler can not set (the caller sets ReadHeaderTimeout).
func LimitHTTP(hs *http.Server) {
	hs.IdleTimeout, hs.MaxHeaderBytes = 120*time.Second, maxHeaderBytes
	hs.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: maxStreams, MaxReceiveBufferPerConnection: h2Buffer,
		MaxReceiveBufferPerStream: h2Buffer}
}

var errOverload = errors.New("too many requests in progress")

// budget is a limit of bytes, with a part for each source.
type budget struct {
	all, source int64 // the limits

	mu      sync.Mutex
	used    int64
	sources map[string]int64
	waiters int
	freed   chan struct{} // closed and replaced when bytes become free
}

func newBudget(all, source int64) *budget {
	return &budget{all: all, source: source, sources: map[string]int64{}, freed: make(chan struct{})}
}

// take reserves n bytes for the source. When the source has its part, it fails at once; when the budget of all sources
// is used, it waits until bytes become free, at most wait.
func (b *budget) take(src string, n int64, wait time.Duration) error {
	var timer *time.Timer
	for {
		b.mu.Lock()
		if b.sources[src]+n > b.source {
			b.mu.Unlock()
			return errOverload
		}
		if b.used+n <= b.all {
			b.used += n
			b.sources[src] += n
			b.mu.Unlock()
			return nil
		}
		if wait <= 0 || b.waiters >= budgetWaiters {
			b.mu.Unlock()
			return errOverload
		}
		if timer == nil {
			timer = time.NewTimer(wait)
			defer timer.Stop()
		}
		b.waiters++
		freed := b.freed
		b.mu.Unlock()
		var late bool
		select {
		case <-freed:
		case <-timer.C:
			late = true
		}
		b.mu.Lock()
		b.waiters--
		b.mu.Unlock()
		if late {
			return errOverload
		}
	}
}

func (b *budget) give(src string, n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if b.sources[src] -= n; b.sources[src] <= 0 {
		delete(b.sources, src)
	}
	close(b.freed)
	b.freed = make(chan struct{})
}

// bodies are the budgets of the requests before the authentication: one for the sources on the internet, and one for
// the sources in the overlay (they have a valid certificate): a flood from the internet does not stop the devices.
type bodies struct {
	underlay, overlay *budget
	time, wait        time.Duration
}

func newBodies() *bodies {
	return &bodies{underlay: newBudget(budgetAll, budgetSource), overlay: newBudget(budgetAll, budgetSource),
		time: bodyTime, wait: bodyWait}
}

// limitBody reads the body of each request before next, inside the time and the budget. The part of the budget is free
// when the request is authenticated (release) or ends.
func (s *Server) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" { // no body, and an answer also in an overload
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.bodies.time))
			next.ServeHTTP(w, r)
			return
		}
		src := sourceKey(r.RemoteAddr)
		b := s.bodies.underlay
		if s.fromOverlay(r) {
			b = s.bodies.overlay
		}
		var held int64
		take := func(n int64) error {
			err := b.take(src, n, s.bodies.wait)
			if err == nil {
				held += n
			}
			return err
		}
		release := sync.OnceFunc(func() { b.give(src, held) })
		defer release()

		cost := int64(requestCost)
		for k, vs := range r.Header {
			for _, v := range vs {
				cost += int64(len(k) + len(v))
			}
		}
		err := take(cost)
		var body []byte
		if err == nil {
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Now().Add(s.bodies.time)) // not supported: only in a test without a connection
			body, err = readBody(r.Body, take)
			if err == nil {
				_ = rc.SetReadDeadline(time.Time{}) // the handler can be a long-poll
			} // else the deadline stays: after the answer, net/http reads the rest of the body with HTTP/1.1
		}
		var large *http.MaxBytesError
		switch {
		case err == nil:
		case errors.As(err, &large):
			s.refuse(r, "too-large", err)
			http.Error(w, "request body", http.StatusRequestEntityTooLarge)
			return
		case errors.Is(err, errOverload):
			s.refuse(r, "overload", err)
			w.Header().Set("Retry-After", "5")
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		case errors.Is(err, os.ErrDeadlineExceeded):
			s.refuse(r, "slow-body", err)
			w.Header().Set("Connection", "close")
			http.Error(w, "the request body is too slow", http.StatusRequestTimeout)
			return
		default:
			s.refuse(r, "body", err)
			http.Error(w, "request body", http.StatusBadRequest)
			return
		}
		r.Body = &readyBody{Reader: bytes.NewReader(body), bytes: body, release: release}
		next.ServeHTTP(w, r)
	})
}

// readyBody is a body in memory.
type readyBody struct {
	*bytes.Reader
	bytes   []byte
	release func()
}

func (*readyBody) Close() error { return nil }

// readBody reads r to its end and reserves the budget for each step before it keeps the bytes.
func readBody(r io.Reader, take func(int64) error) ([]byte, error) {
	var out []byte
	buf := make([]byte, 4<<10) // most requests are small
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if terr := take(int64(n)); terr != nil {
				return nil, terr
			}
			out = append(out, buf[:n]...)
			if n == len(buf) && len(buf) < bodyChunk {
				buf = make([]byte, bodyChunk)
			}
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// fromOverlay reports whether the source of the request is an address of the overlay.
func (s *Server) fromOverlay(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && s.InOverlay(ap.Addr())
}

// InOverlay reports whether an address is in the overlay (false before the node has the network). The networks do not
// change, so the server reads them once: the listener asks for each connection, also in a flood.
func (s *Server) InOverlay(a netip.Addr) bool {
	nets := s.overlayNets.Load()
	if nets == nil {
		n, err := s.network(context.Background())
		if err != nil {
			return false
		}
		nets = &[2]netip.Prefix{n.cidr4, n.cidr6}
		s.overlayNets.Store(nets)
	}
	a = a.Unmap().WithZone("")
	return nets[0].Contains(a) || nets[1].Contains(a)
}

// refuse counts a refused request and logs it: at most one line each refusedLogEvery for each source, with short texts
// (S-590: a client without credentials must not fill the journal).
func (s *Server) refuse(r *http.Request, reason string, err error) {
	s.metrics.apiRefused.WithLabelValues(reason).Inc()
	if s.limits.refusedLog.Allow(sourceKey(r.RemoteAddr), s.cfg.Now()) > 0 {
		return
	}
	s.log.LogAttrs(r.Context(), slog.LevelInfo, "request refused", slog.String("reason", reason),
		slog.String("path", short(r.URL.Path)), slog.String("remote", r.RemoteAddr), slog.String("error", short(err.Error())))
}

// short cuts a text of a client for a log line.
func short(s string) string {
	if len(s) > maxLogText {
		return strings.ToValidUTF8(s[:maxLogText], "") + "…"
	}
	return s
}
