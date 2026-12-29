//go:build cgo && linux

// Command libmagrathea-embed is the library with a C ABI that runs Nebula and the client of an instance of a workload
// class in the process of an application (plan 73 §7, ADR-0102, ADR-0098): libmagrathea-embed.so.0, built with
// -buildmode=c-shared. The C API is magrathea_embed.h; embed.c has its exported functions, which check the fork before
// they enter Go. The Go part wraps internal/embed (no second implementation, ADR-0004): it gives each connection to
// the application as one end of a socket pair and copies the data.
package main

/*
#include <stdlib.h>
#include "internal.h"

static void magrathea_call_log(magrathea_embed_log_fn fn, void *ctx, int level, const char *line) {
	fn(ctx, level, line);
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime/cgo"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"golang.org/x/sys/unix"
)

// Version is the version of the library (the build sets it).
var Version = "dev"

func main() {}

// The status codes of magrathea_embed.h.
const (
	codeOK         = int(C.MAGRATHEA_EMBED_OK)
	codeInvalid    = int(C.MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT)
	codeInternal   = int(C.MAGRATHEA_EMBED_ERR_INTERNAL)
	codeConfig     = int(C.MAGRATHEA_EMBED_ERR_CONFIG)
	codeStopped    = int(C.MAGRATHEA_EMBED_ERR_STOPPED)
	codeTimeout    = int(C.MAGRATHEA_EMBED_ERR_TIMEOUT)
	codeNotRunning = int(C.MAGRATHEA_EMBED_ERR_NOT_RUNNING)
	codeFailed     = int(C.MAGRATHEA_EMBED_ERR_FAILED)
)

// maxConnsLimit is the highest value of config_set_max_conns.
const maxConnsLimit = 65536

// The fields of the text values of a configuration.
const (
	fieldJoin = iota
	fieldToken
	fieldTokenFile
	fieldClass
	fieldInstance
	fieldStateDir
)

// config is the Go object of a magrathea_embed_config.
type config struct {
	mu     sync.Mutex
	c      embed.Config
	logFn  C.magrathea_embed_log_fn
	logCtx unsafe.Pointer // a pointer of the application (C memory): Go only gives it back
}

// setText sets a text field.
func (c *config) setText(field int, v string) int {
	if strings.IndexByte(v, 0) >= 0 {
		return codeInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch field {
	case fieldJoin:
		c.c.Join = strings.TrimSpace(v)
	case fieldToken:
		c.c.Token = strings.TrimSpace(v)
	case fieldTokenFile:
		c.c.K8sTokenFile = v
	case fieldClass:
		c.c.Class = v
	case fieldInstance:
		c.c.Instance = v
	case fieldStateDir:
		c.c.StateDir = v
	default:
		return codeInvalid
	}
	return codeOK
}

// setWrappingKey sets the wrapping key (32 bytes).
func (c *config) setWrappingKey(key []byte) int {
	if len(key) != 32 {
		return codeInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.c.WrappingKey = append([]byte(nil), key...)
	return codeOK
}

// setWrappingKeyFile reads the wrapping key from a file of 32 bytes.
func (c *config) setWrappingKeyFile(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return codeInvalid
	}
	return c.setWrappingKey(b)
}

// setMaxConns sets the limit of the open connections.
func (c *config) setMaxConns(n int) int {
	if n < 1 || n > maxConnsLimit {
		return codeInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.c.MaxConns = n
	return codeOK
}

// snapshot is a copy of the configuration for start, with the logger.
func (c *config) snapshot() embed.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg := c.c
	cfg.WrappingKey = append([]byte(nil), c.c.WrappingKey...) // nil stays nil
	cfg.Version = Version
	if c.logFn != nil {
		cfg.Log = slog.New(&logHandler{sink: &logSink{fn: c.logFn, ctx: c.logCtx}})
	} else {
		cfg.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return cfg
}

// lineSink takes the lines of the log.
type lineSink interface {
	write(level slog.Level, line string)
}

// logSink calls the log callback of the application, one call at a time.
type logSink struct {
	mu  sync.Mutex
	fn  C.magrathea_embed_log_fn
	ctx unsafe.Pointer
}

func (s *logSink) write(level slog.Level, line string) {
	cs := C.CString(line)
	defer C.free(unsafe.Pointer(cs))
	s.mu.Lock()
	defer s.mu.Unlock()
	C.magrathea_call_log(s.fn, s.ctx, C.int(level), cs)
}

// logHandler gives each record as one line "message key=value …" to the callback (level Info and higher).
type logHandler struct {
	sink   lineSink
	attrs  []slog.Attr
	prefix string // the groups ("a.b.")
}

func (h *logHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelInfo }

func (h *logHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	for _, a := range h.attrs {
		writeAttr(&b, "", a)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&b, h.prefix, a)
		return true
	})
	h.sink.write(r.Level, b.String())
	return nil
}

// writeAttr writes " key=value" (a value with a space or a quote is quoted).
func writeAttr(b *strings.Builder, prefix string, a slog.Attr) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		for _, g := range v.Group() {
			writeAttr(b, prefix+a.Key+".", g)
		}
		return
	}
	s := v.String()
	if s == "" || strings.ContainsAny(s, " \"=\n\t") {
		s = strconv.Quote(s)
	}
	b.WriteString(" " + prefix + a.Key + "=" + s)
}

func (h *logHandler) WithAttrs(as []slog.Attr) slog.Handler {
	n := *h
	n.attrs = append(append([]slog.Attr(nil), h.attrs...), prefixed(h.prefix, as)...)
	return &n
}

func (h *logHandler) WithGroup(name string) slog.Handler {
	n := *h
	n.prefix = h.prefix + name + "."
	return &n
}

// prefixed puts the groups before the keys.
func prefixed(prefix string, as []slog.Attr) []slog.Attr {
	if prefix == "" {
		return as
	}
	out := make([]slog.Attr, len(as))
	for i, a := range as {
		out[i] = slog.Attr{Key: prefix + a.Key, Value: a.Value}
	}
	return out
}

// instance is the Go object of a magrathea_embed.
type instance struct {
	in *embed.Instance
}

// status is the JSON of magrathea_embed_status.
type status struct {
	Enrolled  bool   `json:"enrolled"`
	Running   bool   `json:"running"`
	Device    string `json:"device"`
	Name      string `json:"name"`
	NotAfter  string `json:"not_after"`
	Keys      string `json:"keys"`
	LastError string `json:"last_error"`
}

func (i *instance) statusJSON() []byte {
	st := i.in.Status()
	s := status{Enrolled: st.Enrolled, Running: st.Running, Device: st.Device, Name: st.Name, Keys: st.Keys,
		LastError: st.LastError}
	if !st.NotAfter.IsZero() {
		s.NotAfter = st.NotAfter.UTC().Format(time.RFC3339)
	}
	b, err := json.Marshal(&s)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// contextOf returns a context with the time limit of a call (-1: none).
func contextOf(timeoutMs int) (context.Context, context.CancelFunc) {
	if timeoutMs < 0 {
		return context.WithCancel(context.Background())
	}
	return context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
}

func (i *instance) wait(timeoutMs int) int {
	ctx, cancel := contextOf(timeoutMs)
	defer cancel()
	switch err := i.in.Wait(ctx); {
	case err == nil:
		return codeOK
	case errors.Is(err, embed.ErrStopped):
		return codeStopped
	}
	return codeTimeout
}

func (i *instance) leave(timeoutMs int) (int, error) {
	if !i.in.Status().Running {
		return codeNotRunning, errors.New("the first start of the instance is not done")
	}
	ctx, cancel := contextOf(timeoutMs)
	defer cancel()
	if err := i.in.Leave(ctx); err != nil {
		return codeFailed, err
	}
	return codeOK, nil
}

// accepted is a connection of the accept goroutine of a listener (or its last error).
type accepted struct {
	c   net.Conn
	id  *serviceid.Identity
	err error
}

// acceptor is the part of embed.Listener that a listener uses.
type acceptor interface {
	Accept() (net.Conn, *serviceid.Identity, error)
	Close() error
}

// listener is the Go object of a magrathea_listener. One goroutine accepts; accept takes its connections with a time
// limit.
type listener struct {
	l      acceptor
	ch     chan accepted
	closed chan struct{}
	once   sync.Once
	start  sync.Once

	mu   sync.Mutex
	last error // the error that ended the accept goroutine
}

func newListener(l acceptor) *listener {
	return &listener{l: l, ch: make(chan accepted), closed: make(chan struct{})}
}

// loop accepts until an error.
func (l *listener) loop() {
	for {
		c, id, err := l.l.Accept()
		select {
		case l.ch <- accepted{c: c, id: id, err: err}:
		case <-l.closed:
			if c != nil {
				_ = c.Close()
			}
			return
		}
		if err != nil {
			return
		}
	}
}

// accept waits for a connection and gives the end of a socket pair of the application.
func (l *listener) accept(timeoutMs int) (int, int, []byte) {
	l.start.Do(func() { go l.loop() })
	l.mu.Lock()
	last := l.last
	l.mu.Unlock()
	if last != nil {
		return codeOf(last), -1, nil
	}
	var timer <-chan time.Time
	if timeoutMs >= 0 {
		t := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
		defer t.Stop()
		timer = t.C
	}
	var a accepted
	select {
	case a = <-l.ch:
	case <-l.closed:
		return codeStopped, -1, nil
	case <-timer:
		return codeTimeout, -1, nil
	}
	if a.err != nil {
		l.mu.Lock()
		l.last = a.err
		l.mu.Unlock()
		return codeOf(a.err), -1, nil
	}
	fd, err := pair(a.c)
	if err != nil {
		_ = a.c.Close()
		return codeFailed, -1, nil
	}
	return codeOK, fd, identityJSON(a.id)
}

// close ends the listener and its accept goroutine.
func (l *listener) close() {
	l.once.Do(func() {
		close(l.closed)
		_ = l.l.Close()
	})
}

// codeOf returns the status code of an error of Accept.
func codeOf(err error) int {
	if errors.Is(err, embed.ErrStopped) || errors.Is(err, net.ErrClosed) {
		return codeStopped
	}
	return codeFailed
}

// hupPoll is the interval of the check for the full close of the application (S-628).
const hupPoll = 500 * time.Millisecond

// pair makes a socket pair for a connection of the overlay and copies the data in both directions in goroutines. It
// returns the end of the application. An end of the data (EOF, shutdown(SHUT_WR) of the application) closes only the
// write side of the other end; an error closes both. After an end of the data of the application, the library looks
// for the full close of its end (close(fd): POLLHUP on the end of the library) and then closes the connection of the
// overlay, also when the caller stays silent (S-628): else the connection keeps its place in max_conns.
func pair(c net.Conn) (int, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	f := os.NewFile(uintptr(fds[0]), "magrathea-embed")
	pc, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		_ = syscall.Close(fds[1])
		return -1, err
	}
	uc := pc.(*net.UnixConn)
	var once sync.Once
	done := make(chan struct{})
	abort := func() {
		once.Do(func() {
			close(done)
			_ = c.Close()
			_ = uc.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // the overlay to the application
		defer wg.Done()
		if _, err := io.Copy(uc, c); err != nil {
			abort()
			return
		}
		_ = uc.CloseWrite()
	}()
	go func() { // the application to the overlay
		defer wg.Done()
		if _, err := io.Copy(c, uc); err != nil {
			abort()
			return
		}
		if cw, ok := c.(interface{ CloseWrite() error }); !ok || cw.CloseWrite() != nil {
			abort()
			return
		}
		watchHangup(uc, done, abort)
	}()
	go func() {
		wg.Wait()
		abort()
	}()
	return fds[1], nil
}

// watchHangup calls abort when the application closed its end of the socket pair (POLLHUP on uc), until done.
func watchHangup(uc *net.UnixConn, done <-chan struct{}, abort func()) {
	rc, err := uc.SyscallConn()
	if err != nil {
		abort()
		return
	}
	t := time.NewTicker(hupPoll)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		hup := false
		if err := rc.Control(func(fd uintptr) {
			p := []unix.PollFd{{Fd: int32(fd)}}
			if n, err := unix.Poll(p, 0); err == nil && n > 0 && p[0].Revents&(unix.POLLHUP|unix.POLLERR) != 0 {
				hup = true
			}
		}); err != nil || hup {
			abort()
			return
		}
	}
}

// identityJSON is the JSON of the identity: the form of libmagrathea-serviceid (the TLV 0xE0 with the version 1,
// without the addresses; plan 74 step e, question 636).
func identityJSON(id *serviceid.Identity) []byte {
	cp := serviceid.Identity{Kind: serviceid.KindUnknown}
	if id != nil {
		cp = *id
	}
	cp.V = serviceid.Version
	b, err := json.Marshal(&cp)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// The C objects.
type (
	cConfig   = C.struct_magrathea_embed_config
	cInstance = C.struct_magrathea_embed
	cListener = C.struct_magrathea_listener
)

// guard turns a panic into MAGRATHEA_EMBED_ERR_INTERNAL.
func guard(rc *C.int) {
	if recover() != nil {
		*rc = C.int(codeInternal)
	}
}

// setError sets *out to a C text of err (out may be NULL).
func setError(out **C.char, err error) {
	if out != nil && err != nil {
		*out = C.CString(err.Error())
	}
}

func configOf(cc *cConfig) *config       { return cgo.Handle(cc.handle).Value().(*config) }
func instanceOf(ci *cInstance) *instance { return cgo.Handle(ci.handle).Value().(*instance) }
func listenerOf(cl *cListener) *listener { return cgo.Handle(cl.handle).Value().(*listener) }

// versionText is the static C text of magrathea_embed_version (never released).
var (
	versionOnce sync.Once
	versionText *C.char
)

//export magrathea_go_version
func magrathea_go_version() *C.char {
	versionOnce.Do(func() { versionText = C.CString(Version) })
	return versionText
}

//export magrathea_go_config_new
func magrathea_go_config_new() (cc *cConfig) {
	defer func() {
		if recover() != nil {
			cc = nil
		}
	}()
	cc = (*cConfig)(C.calloc(1, C.sizeof_struct_magrathea_embed_config))
	cc.handle = C.uintptr_t(cgo.NewHandle(&config{}))
	return cc
}

//export magrathea_go_config_free
func magrathea_go_config_free(cc *cConfig) {
	defer func() { _ = recover() }()
	h := cgo.Handle(cc.handle)
	_ = h.Value().(*config) // panics for an object that is not valid: then the memory stays
	h.Delete()
	cc.handle = 0
	C.free(unsafe.Pointer(cc))
}

//export magrathea_go_config_set_text
func magrathea_go_config_set_text(cc *cConfig, field C.int, v *C.char) (rc C.int) {
	defer guard(&rc)
	return C.int(configOf(cc).setText(int(field), C.GoString(v)))
}

//export magrathea_go_config_set_wrapping_key
func magrathea_go_config_set_wrapping_key(cc *cConfig, key *C.uint8_t, n C.size_t) (rc C.int) {
	defer guard(&rc)
	if n != 32 {
		return C.int(codeInvalid)
	}
	return C.int(configOf(cc).setWrappingKey(C.GoBytes(unsafe.Pointer(key), 32)))
}

//export magrathea_go_config_set_wrapping_key_file
func magrathea_go_config_set_wrapping_key_file(cc *cConfig, path *C.char) (rc C.int) {
	defer guard(&rc)
	return C.int(configOf(cc).setWrappingKeyFile(C.GoString(path)))
}

//export magrathea_go_config_set_max_conns
func magrathea_go_config_set_max_conns(cc *cConfig, n C.int) (rc C.int) {
	defer guard(&rc)
	return C.int(configOf(cc).setMaxConns(int(n)))
}

//export magrathea_go_config_set_log
func magrathea_go_config_set_log(cc *cConfig, fn C.magrathea_embed_log_fn, ctx unsafe.Pointer) (rc C.int) {
	defer guard(&rc)
	c := configOf(cc)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logFn, c.logCtx = fn, ctx
	return C.int(codeOK)
}

//export magrathea_go_start
func magrathea_go_start(cc *cConfig, out **cInstance, errText **C.char) (rc C.int) {
	defer guard(&rc)
	in, err := embed.Start(configOf(cc).snapshot())
	if err != nil {
		setError(errText, err)
		return C.int(codeConfig)
	}
	ci := (*cInstance)(C.calloc(1, C.sizeof_struct_magrathea_embed))
	ci.handle = C.uintptr_t(cgo.NewHandle(&instance{in: in}))
	*out = ci
	return C.int(codeOK)
}

//export magrathea_go_wait
func magrathea_go_wait(ci *cInstance, timeoutMs C.int) (rc C.int) {
	defer guard(&rc)
	return C.int(instanceOf(ci).wait(int(timeoutMs)))
}

//export magrathea_go_status
func magrathea_go_status(ci *cInstance) (out *C.char) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	return C.CString(string(instanceOf(ci).statusJSON()))
}

//export magrathea_go_listen
func magrathea_go_listen(ci *cInstance, port C.uint16_t, out **cListener, errText **C.char) (rc C.int) {
	defer guard(&rc)
	if port == 0 {
		return C.int(codeInvalid)
	}
	l, err := instanceOf(ci).in.Listen(uint16(port))
	if err != nil {
		setError(errText, err)
		return C.int(codeOf(err))
	}
	cl := (*cListener)(C.calloc(1, C.sizeof_struct_magrathea_listener))
	cl.handle = C.uintptr_t(cgo.NewHandle(newListener(l)))
	*out = cl
	return C.int(codeOK)
}

//export magrathea_go_accept
func magrathea_go_accept(cl *cListener, timeoutMs C.int, fd *C.int, identity **C.char) (rc C.int) {
	defer guard(&rc)
	code, f, id := listenerOf(cl).accept(int(timeoutMs))
	if code != codeOK {
		return C.int(code)
	}
	*fd = C.int(f)
	if identity != nil {
		*identity = C.CString(string(id))
	}
	return C.int(codeOK)
}

//export magrathea_go_listener_close
func magrathea_go_listener_close(cl *cListener) {
	defer func() { _ = recover() }()
	h := cgo.Handle(cl.handle)
	h.Value().(*listener).close()
	h.Delete()
	cl.handle = 0
	C.free(unsafe.Pointer(cl))
}

//export magrathea_go_leave
func magrathea_go_leave(ci *cInstance, timeoutMs C.int, errText **C.char) (rc C.int) {
	defer guard(&rc)
	code, err := instanceOf(ci).leave(int(timeoutMs))
	setError(errText, err)
	return C.int(code)
}

//export magrathea_go_stop
func magrathea_go_stop(ci *cInstance) {
	defer func() { _ = recover() }()
	h := cgo.Handle(ci.handle)
	h.Value().(*instance).in.Stop()
	h.Delete()
	ci.handle = 0
	C.free(unsafe.Pointer(ci))
}
