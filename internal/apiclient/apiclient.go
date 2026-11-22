// Package apiclient makes HTTP clients for the Magrathea API: TLS with pins, and signed requests (plans/16).
package apiclient

import (
	"bytes"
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
	Node   string           // node ID of the target node
	Now    func() time.Time // default time.Now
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
	h, err := sign.SignRequest(t.Signer, req.Method, req.URL.Path, t.Node, body, now(), nil)
	if err != nil {
		return nil, err
	}
	r := req.Clone(req.Context())
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set(sign.RequestHeaderName, h)
	return t.Base.RoundTrip(r)
}

// DialTimeout is the connect timeout of the API clients.
var DialTimeout = 5 * time.Second

// New returns an HTTP client for a node: TLS with the pins, and signed requests if signer is not nil.
func New(pins [][]byte, signer sign.Signer, node string) *http.Client {
	// Short connect timeouts: the agent tries the next endpoint (overlay, then underlay) when a node does not
	// answer; the OS default of minutes would block the fallback.
	var rt http.RoundTripper = &http.Transport{
		TLSClientConfig:     tlspin.ClientConfig(pins),
		ForceAttemptHTTP2:   true,
		DialContext:         (&net.Dialer{Timeout: DialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
	}
	if signer != nil {
		rt = &SigningTransport{Base: rt, Signer: signer, Node: node}
	}
	return &http.Client{Transport: rt}
}
