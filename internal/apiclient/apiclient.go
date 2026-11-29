// Package apiclient makes HTTP clients for the Magrathea API: TLS with pins, and signed requests (plans/16).
package apiclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// SigningTransport signs each request with the device signing key for one target node. It signs the exact bytes
// of the request body, as they go on the wire (plans/16).
type SigningTransport struct {
	Base   http.RoundTripper
	Signer sign.Signer
	Node   string // node ID of the target node
	OSUser string // operating-system user of a local frontend (plans/13); empty for the agent
	// Session is the value of the session header (server.SessionHeader), or empty.
	Session string
	Now     func() time.Time // default time.Now
	// Header makes the signature header instead of Signer (the agent socket signs, plans/13).
	Header func(method, path string, bodySHA256 [32]byte) (string, error)
	// Clock, if set, corrects the time of the signature with the clock of the node (plans/16).
	Clock *Clock
}

// Clock is the difference between the clock of the node and the local clock. The node sends its time in the
// HTTP header Date of each answer (TLS with pins: only the node can set it). A device with a wrong clock thus signs
// requests with the time of the node, and the replay check of the node (5 min) accepts them (plans/08: a clock
// error of 30 min must not stop the renewals). The correction changes only the time that this client signs; the
// node checks each request as before.
type Clock struct{ offset atomic.Int64 } // nanoseconds

// Offset returns the difference (node time - local time).
func (c *Clock) Offset() time.Duration { return time.Duration(c.offset.Load()) }

// observe records the time of the node from an answer. Date has a resolution of 1 s: a difference of less than
// 2 s is ignored.
func (c *Clock) observe(resp *http.Response, local time.Time) {
	t, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return
	}
	d := t.Sub(local.Truncate(time.Second))
	if d.Abs() < 2*time.Second {
		d = 0
	}
	c.offset.Store(int64(d))
}

// RoundTrip implements http.RoundTripper.
func (t *SigningTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
		req.Body.Close()
	}
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	var h string
	var err error
	if t.Header != nil {
		h, err = t.Header(req.Method, req.URL.Path, sha256.Sum256(body))
	} else {
		ts := now()
		if t.Clock != nil {
			ts = ts.Add(t.Clock.Offset())
		}
		h, err = sign.SignRequest(t.Signer, req.Method, req.URL.Path, t.Node, t.OSUser, body, ts, nil)
	}
	if err != nil {
		return nil, err
	}
	r := req.Clone(req.Context())
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set(sign.RequestHeaderName, h)
	if t.Session != "" {
		r.Header.Set(sessionHeader, t.Session)
	}
	resp, err := t.Base.RoundTrip(r)
	if err == nil && t.Clock != nil {
		t.Clock.observe(resp, now())
	}
	return resp, err
}

// sessionHeader is the header of the session token (the same as server.SessionHeader).
const sessionHeader = "Magrathea-Session"

// EncodeSession returns the value of the session header for a signed session (plans/13).
func EncodeSession(s *signv1.Signed) (string, error) {
	b, err := proto.Marshal(s)
	return base64.RawURLEncoding.EncodeToString(b), err
}

// DialTimeout is the connect timeout of the API clients.
var DialTimeout = 5 * time.Second

// Pinned returns the HTTP transport with TLS pins and the timeouts of the API clients. The transports with the same
// pins are one transport: the frontends make a client for each call, and the calls reuse the connections (else each
// call leaves an idle connection on the node, and a frontend reaches the limit of the open connections of its
// address: S-04 of the review of 2026-11-29).
func Pinned(pins [][]byte) http.RoundTripper {
	var key strings.Builder
	for _, p := range pins {
		fmt.Fprintf(&key, "%d:%s", len(p), p)
	}
	pinnedMu.Lock()
	defer pinnedMu.Unlock()
	if t, ok := pinned[key.String()]; ok {
		return t
	}
	t := newPinned(pins)
	pinned[key.String()] = t
	return t
}

var (
	pinnedMu sync.Mutex
	pinned   = map[string]*http.Transport{}
)

func newPinned(pins [][]byte) *http.Transport {
	return &http.Transport{
		TLSClientConfig:     tlspin.ClientConfig(pins),
		ForceAttemptHTTP2:   true,
		DialContext:         (&net.Dialer{Timeout: DialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		// A connection that died without a close (for example, the network of a laptop went away): HTTP/2 pings
		// find it, and the next request makes a new connection (plans/08 G4).
		HTTP2: &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 10 * time.Second},
	}
}

// New returns an HTTP client for a node: TLS with the pins, and signed requests if signer is not nil.
func New(pins [][]byte, signer sign.Signer, node string) *http.Client {
	return NewFor(pins, signer, node, "", "")
}

// NewFor is New for a local frontend: the operating-system user and the session go into each request.
func NewFor(pins [][]byte, signer sign.Signer, node, osUser, session string) *http.Client {
	return NewWithClock(pins, signer, node, osUser, session, nil)
}

// NewWithClock is NewFor with the correction of the signature time by clock (nil: none).
func NewWithClock(pins [][]byte, signer sign.Signer, node, osUser, session string, clock *Clock) *http.Client {
	// Short connect timeouts: the agent tries the next endpoint (overlay, then underlay) when a node does not
	// answer; the OS default of minutes would block the fallback.
	rt := Pinned(pins)
	if signer != nil {
		rt = &SigningTransport{Base: rt, Signer: signer, Node: node, OSUser: osUser, Session: session, Clock: clock}
	}
	return &http.Client{Transport: rt}
}
