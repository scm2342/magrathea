// Package connstat measures each new tunnel of this device (plan 65 §2, IDEA-0058): the time from the start of the
// handshake until the tunnel carries traffic, the path (direct, a relay, or a timeout), the number of tries, whether the
// first addresses did not answer, and the cause of the start. The source is the log of Nebula: Recorder wraps the log
// handler of Nebula and reads the lines of the handshakes (with the patch 0002 of third_party, the field tries).
//
// The values stay in memory (the newest Max). On Linux, the BSDs, macOS and Windows Nebula is its own process: it
// writes them into a file of its runtime folder (FileName), and the agent reads the file. On Android Nebula runs in
// the core, which asks the recorder directly. No value leaves the device for this measurement.
package connstat

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/replacefile"
)

// FileName is the file of the values in the runtime folder of magrathea nebula.
const FileName = "connects.json"

// Max is the number of the connects that the recorder keeps.
const Max = 200

// maxPending limits the handshakes without an end (their first addresses).
const maxPending = 1000

// networkWindow: a handshake that starts this long after a change of the network has the cause CauseNetwork.
const networkWindow = time.Minute

// The paths of a connect.
const (
	PathDirect  = "direct"
	PathRelay   = "relay"
	PathTimeout = "timeout"
)

// The causes of a connect.
const (
	CausePacket  = "packet"  // a packet of an application waited for the tunnel
	CauseNebula  = "nebula"  // Nebula started it without a waiting packet (a new handshake, a punch, the lighthouse)
	CauseNetwork = "network" // it started shortly after a change of the network of the host
)

// Connect is one new tunnel that this device started.
type Connect struct {
	TimeMs     int64  `json:"time_ms"`               // the end of the handshake (or the timeout)
	Peer       string `json:"peer"`                  // the first overlay address of the peer
	Name       string `json:"name,omitempty"`        // the name in the certificate of the peer
	DurationMs int64  `json:"duration_ms"`           // from the start of the handshake
	Path       string `json:"path"`                  // PathDirect, PathRelay or PathTimeout
	Remote     string `json:"remote,omitempty"`      // the address that answered (of the relay for PathRelay)
	Tries      int    `json:"tries"`                 // the handshake messages that this device sent
	OldAddress bool   `json:"old_address,omitempty"` // direct, but not from the first addresses that Nebula tried
	Cause      string `json:"cause"`                 // CausePacket, CauseNebula or CauseNetwork
}

// Options of a recorder.
type Options struct {
	Now func() time.Time
	// LocalAddrs gives the addresses of the host (nil: none). A change between two handshakes is a change of the
	// network (the desktops: Nebula sees no event of the network).
	LocalAddrs func() []string
}

// Recorder keeps the newest connects.
type Recorder struct {
	opt Options

	mu        sync.Mutex
	ring      []Connect
	next      int
	dirty     bool
	pending   map[uint32]pendingHandshake
	changedAt time.Time
	addrs     string

	fileMu sync.Mutex // the writes of the file and Close
	closed bool       // under fileMu: no more writes
}

type pendingHandshake struct {
	first []string
	start time.Time
	cause string
}

// New returns a recorder.
func New(opt Options) *Recorder {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Recorder{opt: opt, pending: map[uint32]pendingHandshake{}}
}

// MarkNetworkChange records a change of the network of the host now (Android: the app gives the new underlay).
func (r *Recorder) MarkNetworkChange() {
	r.mu.Lock()
	r.changedAt = r.opt.Now()
	r.mu.Unlock()
}

// Reset deletes the connects and the handshakes that wait for an answer (R-16: a stop of Nebula deletes the values).
func (r *Recorder) Reset() {
	r.mu.Lock()
	r.ring, r.next, r.dirty = nil, 0, true
	clear(r.pending)
	r.mu.Unlock()
}

// Snapshot returns the connects, the newest first.
func (r *Recorder) Snapshot() []Connect {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := append(slices.Clone(r.ring[r.next:]), r.ring[:r.next]...)
	slices.Reverse(out)
	return out
}

func (r *Recorder) pendingLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending)
}

// Handler wraps the handler of Nebula: each line goes to next without a change; the recorder reads the lines of the
// handshakes.
func (r *Recorder) Handler(next slog.Handler) slog.Handler { return handler{r: r, next: next} }

type handler struct {
	r     *Recorder
	next  slog.Handler
	attrs []slog.Attr // the attributes of With (the host info of Nebula: vpnAddrs)
}

// Enabled is true for the level info also when the log of Nebula has a higher level (for example warning): the lines
// of the handshakes are at the level info. Handle gives a line to next only when next wants its level.
func (h handler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelInfo || h.next.Enabled(ctx, l)
}

func (h handler) Handle(ctx context.Context, rec slog.Record) error {
	switch rec.Message {
	case "Handshake message sent", "Handshake message received", "Handshake timed out":
		h.r.observe(rec, h.attrs)
	}
	if !h.next.Enabled(ctx, rec.Level) {
		return nil
	}
	return h.next.Handle(ctx, rec)
}

func (h handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return handler{r: h.r, next: h.next.WithAttrs(attrs), attrs: append(slices.Clone(h.attrs), attrs...)}
}

// WithGroup: Nebula does not use groups for the lines of the handshakes; the attributes in a group are not read.
func (h handler) WithGroup(name string) slog.Handler {
	return handler{r: h.r, next: h.next.WithGroup(name), attrs: h.attrs}
}

// fields are the attributes of a line that the recorder reads.
type fields struct {
	vpnAddrs   []netip.Addr
	udpAddrs   []string
	from       string
	certName   string
	index      uint32
	hasIndex   bool
	durationNs int64
	hasDur     bool
	cached     int64
	tries      int64
}

func (f *fields) read(a slog.Attr) {
	v := a.Value.Resolve()
	switch a.Key {
	case "vpnAddrs":
		if x, ok := v.Any().([]netip.Addr); ok {
			f.vpnAddrs = x
		}
	case "udpAddrs":
		if x, ok := v.Any().([]netip.AddrPort); ok {
			f.udpAddrs = f.udpAddrs[:0]
			for _, ap := range x {
				f.udpAddrs = append(f.udpAddrs, ap.String())
			}
		}
	case "from":
		f.from = fmt.Sprint(v.Any())
	case "certName":
		f.certName = v.String()
	case "initiatorIndex":
		if n, ok := number(v); ok {
			f.index, f.hasIndex = uint32(n), true
		}
	case "durationNs":
		f.durationNs, f.hasDur = number(v)
	case "sentCachedPackets":
		f.cached, _ = number(v)
	case "tries":
		f.tries, _ = number(v)
	}
}

func number(v slog.Value) (int64, bool) {
	switch v.Kind() {
	case slog.KindInt64:
		return v.Int64(), true
	case slog.KindUint64:
		return int64(v.Uint64()), true
	}
	switch x := v.Any().(type) {
	case uint32:
		return int64(x), true
	case int:
		return int64(x), true
	}
	return 0, false
}

func (r *Recorder) observe(rec slog.Record, pre []slog.Attr) {
	var f fields
	for _, a := range pre {
		f.read(a)
	}
	rec.Attrs(func(a slog.Attr) bool { f.read(a); return true })
	if !f.hasIndex {
		return
	}
	now := r.opt.Now()
	var local string
	if rec.Message == "Handshake message sent" && r.opt.LocalAddrs != nil {
		local = strings.Join(r.opt.LocalAddrs(), ",")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	switch rec.Message {
	case "Handshake message sent":
		if _, ok := r.pending[f.index]; ok {
			return // a later try: the first addresses stay
		}
		if r.opt.LocalAddrs != nil {
			if r.addrs != "" && local != r.addrs {
				r.changedAt = now
			}
			r.addrs = local
		}
		cause := ""
		if !r.changedAt.IsZero() && now.Sub(r.changedAt) <= networkWindow {
			cause = CauseNetwork
		}
		if len(r.pending) >= maxPending {
			clear(r.pending)
		}
		r.pending[f.index] = pendingHandshake{first: slices.Clone(f.udpAddrs), start: now, cause: cause}
	case "Handshake message received":
		if !f.hasDur { // the responder: the peer started the tunnel
			return
		}
		p := r.pending[f.index]
		delete(r.pending, f.index)
		c := Connect{TimeMs: now.UnixMilli(), Peer: first(f.vpnAddrs), Name: f.certName,
			DurationMs: f.durationNs / int64(time.Millisecond), Tries: int(f.tries), Cause: p.cause}
		if addr, ok := strings.CutSuffix(f.from, " (relayed)"); ok {
			c.Path, c.Remote = PathRelay, addr
		} else {
			c.Path, c.Remote = PathDirect, f.from
			c.OldAddress = len(p.first) > 0 && !slices.Contains(p.first, f.from)
		}
		if c.Cause == "" {
			if !r.changedAt.IsZero() && !p.start.IsZero() && p.start.Sub(r.changedAt) <= networkWindow &&
				!p.start.Before(r.changedAt) {
				c.Cause = CauseNetwork
			} else if f.cached > 0 {
				c.Cause = CausePacket
			} else {
				c.Cause = CauseNebula
			}
		}
		r.add(c)
	case "Handshake timed out":
		p := r.pending[f.index]
		delete(r.pending, f.index)
		cause := p.cause
		if cause == "" {
			cause = CauseNebula
		}
		r.add(Connect{TimeMs: now.UnixMilli(), Peer: first(f.vpnAddrs), DurationMs: f.durationNs / int64(time.Millisecond),
			Path: PathTimeout, Tries: int(f.tries), Cause: cause})
	}
}

func first(a []netip.Addr) string {
	if len(a) == 0 {
		return ""
	}
	return a[0].String()
}

func (r *Recorder) add(c Connect) {
	r.dirty = true
	if len(r.ring) < Max {
		r.ring = append(r.ring, c)
		return
	}
	r.ring[r.next] = c
	r.next = (r.next + 1) % Max
}

// file is the content of FileName.
type file struct {
	WrittenMs int64     `json:"written_ms"`
	Connects  []Connect `json:"connects"`
}

// Flush writes the connects into the file at path (a new file and a rename, mode 0640: the group of the agent reads
// it), when a connect came since the last flush.
func (r *Recorder) Flush(path string) error {
	r.mu.Lock()
	if !r.dirty {
		r.mu.Unlock()
		return nil
	}
	r.dirty = false
	r.mu.Unlock()
	b, err := json.Marshal(file{WrittenMs: r.opt.Now().UnixMilli(), Connects: r.Snapshot()})
	if err != nil {
		return err
	}
	r.fileMu.Lock()
	defer r.fileMu.Unlock()
	if r.closed {
		return nil
	}
	if err := writeAtomic(path, b); err != nil {
		r.mu.Lock()
		r.dirty = true // the next flush tries again
		r.mu.Unlock()
		return err
	}
	return nil
}

// Close deletes the file at path and stops the writes (R-16: the stop of Nebula deletes the values).
func (r *Recorder) Close(path string) {
	r.fileMu.Lock()
	defer r.fileMu.Unlock()
	r.closed = true
	_ = os.Remove(path)
}

// Every is the time between two writes of the file (only after a new connect).
const Every = 5 * time.Second

// Run writes the file at path at once (an empty list after a restart: no old values stay), then each Every until ctx
// ends; then it deletes the file (Close).
func (r *Recorder) Run(ctx context.Context, path string) {
	r.mu.Lock()
	r.dirty = true
	r.mu.Unlock()
	_ = r.Flush(path)
	tick := time.NewTicker(Every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			r.Close(path)
			return
		case <-tick.C:
			_ = r.Flush(path)
		}
	}
}

// ReadFile returns the connects of the file at path (the newest first) and the time of the write.
func ReadFile(path string) ([]Connect, time.Time, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, time.Time{}, err
	}
	if len(f.Connects) > Max {
		f.Connects = f.Connects[:Max]
	}
	return f.Connects, time.UnixMilli(f.WrittenMs).UTC(), nil
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o640); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return replacefile.Replace(tmp, path)
}
