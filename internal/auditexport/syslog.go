package auditexport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/scm2342/magrathea/internal/auditchain"
)

// Syslog is a syslog sink. The targets: tls://host:port (RFC 5425; the system CAs, or ?ca=<file>), and only to the
// loopback tcp://, udp:// (RFC 5426), and unix://<path> (a datagram socket, for example /dev/log). The audit log
// does not go unencrypted over a network.
type Syslog struct {
	target   string
	network  string
	addr     string
	tls      *tls.Config
	hostname string

	mu   sync.Mutex
	conn net.Conn
}

// NewSyslog checks the target and returns its sink; it connects at the first Send.
func NewSyslog(target, hostname string) (*Syslog, error) {
	u, err := url.Parse(target)
	if err != nil || target == "" {
		return nil, fmt.Errorf("auditexport: the syslog target %q: tls://host:port, tcp://, udp:// (loopback) or unix://path", target)
	}
	s := &Syslog{target: target, hostname: hostname}
	if u.Scheme == "unix" {
		if u.Path == "" || u.Host != "" {
			return nil, fmt.Errorf("auditexport: the syslog target %q: unix:///path", target)
		}
		s.network, s.addr = "unixgram", u.Path
		return s, nil
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" || port == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("auditexport: the syslog target %q: <scheme>://host:port", target)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return nil, fmt.Errorf("auditexport: the syslog target %q: the port", target)
	}
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	switch u.Scheme {
	case "tls":
		s.network, s.addr = "tcp", u.Host
		s.tls = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if ca := u.Query().Get("ca"); ca != "" {
			pem, err := os.ReadFile(ca)
			if err != nil {
				return nil, fmt.Errorf("auditexport: the CA of the syslog target: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("auditexport: no certificate in %s", ca)
			}
			s.tls.RootCAs = pool
		}
	case "tcp", "udp":
		if !loopback {
			return nil, fmt.Errorf("auditexport: the syslog target %q: %s only to the loopback (else tls://)", target, u.Scheme)
		}
		s.network, s.addr = u.Scheme, u.Host
	default:
		return nil, fmt.Errorf("auditexport: the syslog target %q: tls://, tcp://, udp:// or unix://", target)
	}
	return s, nil
}

// Name is "syslog <target>".
func (s *Syslog) Name() string { return "syslog " + s.target }

// stream reports whether the transport is a stream (octet counting, RFC 6587 and RFC 5425).
func (s *Syslog) stream() bool { return s.network == "tcp" }

// Send writes the events; after an error, the next Send connects again.
func (s *Syslog) Send(ctx context.Context, events []auditchain.Linked) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil && s.stream() {
		// The first write to a connection that the receiver closed does not fail (TCP): a short read finds the
		// end of the connection before the events go.
		_ = s.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
		if _, err := s.conn.Read(make([]byte, 1)); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			_ = s.conn.Close()
			s.conn = nil
		}
	}
	if s.conn == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		var c net.Conn
		var err error
		if s.tls != nil {
			c, err = (&tls.Dialer{NetDialer: d, Config: s.tls}).DialContext(ctx, s.network, s.addr)
		} else {
			c, err = d.DialContext(ctx, s.network, s.addr)
		}
		if err != nil {
			return err
		}
		s.conn = c
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	for _, e := range events {
		m := Format(e, s.hostname)
		if s.stream() {
			m = append([]byte(strconv.Itoa(len(m))+" "), m...)
		} else if len(m) > 8192 {
			m = m[:8192] // a datagram (RFC 5426: at least 480, usually 2048 or more)
		}
		if _, err := s.conn.Write(m); err != nil {
			_ = s.conn.Close()
			s.conn = nil
			return err
		}
	}
	return nil
}

// Close closes the connection.
func (s *Syslog) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}
