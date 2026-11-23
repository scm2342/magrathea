// Package apiclient makes HTTP clients for the Magrathea API: TLS with pins, and signed requests (plans/16).
package apiclient

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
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
		h, err = sign.SignRequest(t.Signer, req.Method, req.URL.Path, t.Node, t.OSUser, body, now(), nil)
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
	return t.Base.RoundTrip(r)
}

// sessionHeader is the header of the session token (the same as server.SessionHeader).
const sessionHeader = "Magrathea-Session"

// DialTimeout is the connect timeout of the API clients.
var DialTimeout = 5 * time.Second

// Pinned returns the HTTP transport with TLS pins and the timeouts of the API clients.
func Pinned(pins [][]byte) http.RoundTripper {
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
	// Short connect timeouts: the agent tries the next endpoint (overlay, then underlay) when a node does not
	// answer; the OS default of minutes would block the fallback.
	rt := Pinned(pins)
	if signer != nil {
		rt = &SigningTransport{Base: rt, Signer: signer, Node: node, OSUser: osUser, Session: session}
	}
	return &http.Client{Transport: rt}
}
