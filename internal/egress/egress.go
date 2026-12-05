// Package egress is the HTTP client of the requests of a server node to a URL of the state (ADR-0068 P-10, plan 44
// §3.6): the webhook sender and the backup targets. The rule of the addresses at each connection (after DNS), no
// proxy, no redirect, TLS 1.2 or newer, timeouts, and a small limit for an answer that is never shown.
package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// MaxAnswer is the largest part of an answer that the client reads (it is never shown, P-10).
const MaxAnswer = 4 << 10

// Options are the options of a client.
type Options struct {
	// Roots replaces the roots of the web PKI (the optional CA certificate of a backup target; tests). nil: the system.
	Roots *x509.CertPool
	// Timeout is the limit of a whole request (the webhook: 10 seconds; an upload: longer).
	Timeout time.Duration
	// AllowLoopback permits loopback addresses (tests only).
	AllowLoopback bool
	// DialTo replaces the address of each connection (tests only).
	DialTo string
}

// AddrPermitted is the rule of the addresses (ADR-0068, P-10): not loopback, link-local (unicast or multicast),
// unspecified or multicast, also as an IPv4 address in IPv6. Private ranges are permitted (question 292).
func AddrPermitted(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() &&
		!a.IsInterfaceLocalMulticast() && !a.IsMulticast() && !a.IsUnspecified()
}

// OwnAddr reports whether a is an address of this host.
func OwnAddr(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // without the list: refuse
	}
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Unmap() == a {
			return true
		}
	}
	return false
}

// ErrAddr is the error of a connection to an address that the rule refuses.
var ErrAddr = errors.New("egress: the address is not permitted")

// Client returns the HTTP client of the options.
func Client(o Options) *http.Client {
	d := &net.Dialer{Timeout: min(o.Timeout, 10*time.Second), Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		a := ap.Addr().Unmap()
		if o.AllowLoopback && a.IsLoopback() {
			return nil
		}
		if !AddrPermitted(a) || OwnAddr(a) {
			return fmt.Errorf("%w: %s (loopback, link-local, multicast, unspecified or an address of this node)", ErrAddr, a)
		}
		return nil
	}}
	dial := d.DialContext
	if o.DialTo != "" {
		dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, o.DialTo)
		}
	}
	short := min(o.Timeout, 10*time.Second)
	tr := &http.Transport{Proxy: nil, DialContext: dial, TLSHandshakeTimeout: short, ResponseHeaderTimeout: o.Timeout,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.Roots}, ForceAttemptHTTP2: true, MaxIdleConns: 1}
	return &http.Client{Transport: tr, Timeout: o.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Drain reads at most MaxAnswer bytes of an answer and closes it.
func Drain(r io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r, MaxAnswer))
	_ = r.Close()
}
