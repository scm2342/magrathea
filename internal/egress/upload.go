package egress

// The uploads of the backup targets (plan 44 §3.6): the WebDAV client, the fixed reasons of a failure, and the spool
// folder of a node.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The fixed reasons of a failed upload (plan 44 §3.5): no text of the target goes into the state (P-10).
const (
	ReasonConnect      = "connect"
	ReasonTLS          = "tls"
	ReasonAuth         = "auth"
	ReasonRefused      = "refused"
	ReasonServer       = "server"
	ReasonCredentials  = "credentials"
	ReasonSize         = "size"
	ReasonAttestations = "attestations"
)

// Reasons are the fixed reasons, sorted.
var Reasons = []string{ReasonAttestations, ReasonAuth, ReasonConnect, ReasonCredentials, ReasonRefused, ReasonServer,
	ReasonSize, ReasonTLS}

// Error is a failed upload or check with its fixed reason.
type Error struct {
	Reason string
	Err    error
}

func (e *Error) Error() string { return e.Reason + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Reason returns the fixed reason of err (server for an error without one).
func Reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ReasonServer
}

// ErrNotFound is the answer 404 of a check.
var ErrNotFound = errors.New("egress: the object does not exist")

// classify gives a transport error its reason.
func classify(err error) error {
	var cert *tls.CertificateVerificationError
	var rec tls.RecordHeaderError
	var unk x509.UnknownAuthorityError
	var host x509.HostnameError
	var inv x509.CertificateInvalidError
	switch {
	case errors.Is(err, ErrAddr):
		return &Error{ReasonRefused, err}
	case errors.As(err, &cert), errors.As(err, &rec), errors.As(err, &unk), errors.As(err, &host), errors.As(err, &inv),
		strings.Contains(err.Error(), "tls: "):
		return &Error{ReasonTLS, err}
	}
	return &Error{ReasonConnect, err} // DNS, the connection, a timeout
}

// status gives an answer its reason; 2xx is nil.
func status(code int) error {
	switch {
	case code >= 200 && code <= 299:
		return nil
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return &Error{ReasonAuth, fmt.Errorf("the target answered %d", code)}
	case code == http.StatusRequestEntityTooLarge || code == http.StatusInsufficientStorage:
		return &Error{ReasonSize, fmt.Errorf("the target answered %d", code)}
	case code >= 500:
		return &Error{ReasonServer, fmt.Errorf("the target answered %d", code)}
	}
	return &Error{ReasonRefused, fmt.Errorf("the target answered %d", code)}
}

func do(c *http.Client, req *http.Request) error {
	resp, err := c.Do(req)
	if err != nil {
		return classify(err)
	}
	Drain(resp.Body) // never shown (P-10)
	return status(resp.StatusCode)
}

func head(c *http.Client, req *http.Request) (int64, error) {
	resp, err := c.Do(req)
	if err != nil {
		return 0, classify(err)
	}
	Drain(resp.Body)
	if resp.StatusCode == http.StatusNotFound {
		return 0, ErrNotFound
	}
	if err := status(resp.StatusCode); err != nil {
		return 0, err
	}
	return resp.ContentLength, nil
}

// WebDAV is a WebDAV target: the URL of a collection (it ends with /) that the admin made (no MKCOL).
type WebDAV struct {
	URL      string
	User     string
	Password string
}

func (t WebDAV) objectURL(name string) string { return t.URL + uriEncode(name) }

// Put uploads body as the file name of the collection, with If-None-Match: * (no overwrite).
func (t WebDAV) Put(ctx context.Context, c *http.Client, name string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, t.objectURL(name), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("If-None-Match", "*")
	req.SetBasicAuth(t.User, t.Password)
	return do(c, req)
}

// Head returns the size of the file name.
func (t WebDAV) Head(ctx context.Context, c *http.Client, name string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, t.objectURL(name), nil)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(t.User, t.Password)
	return head(c, req)
}

// SpoolKeep is the number of the newest files of the network that the spool folder keeps (plan 44 §3.6).
const SpoolKeep = 7

// WriteSpool writes the file name into the spool folder dir (a temporary file, sync, rename; mode 0640), then
// deletes the older files of the pattern <prefix>*.mgbackup beyond the newest SpoolKeep (by name: the names have the
// time in UTC). A missing folder is the reason refused.
func WriteSpool(dir, name, prefix string, data []byte) error {
	if name != filepath.Base(name) || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".mgbackup") {
		return &Error{ReasonRefused, fmt.Errorf("the name %q", name)}
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return &Error{ReasonRefused, fmt.Errorf("the spool folder %s: %v", dir, err)}
	}
	f, err := os.CreateTemp(dir, ".tmp-"+prefix+"*")
	if err != nil {
		return &Error{ReasonRefused, err}
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o640); err != nil {
		f.Close()
		return &Error{ReasonRefused, err}
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return &Error{ReasonSize, err}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return &Error{ReasonRefused, err}
	}
	if err := f.Close(); err != nil {
		return &Error{ReasonRefused, err}
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return &Error{ReasonRefused, err}
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var mine []string
	for _, e := range entries {
		if n := e.Name(); e.Type().IsRegular() && strings.HasPrefix(n, prefix) && strings.HasSuffix(n, ".mgbackup") {
			mine = append(mine, n)
		}
	}
	slices.Sort(mine)
	for _, n := range mine[:max(0, len(mine)-SpoolKeep)] {
		_ = os.Remove(filepath.Join(dir, n))
	}
	return nil
}

// ObjectName is the name of a backup file (plan 44 §3.6): <network>-<time UTC>-r<revision>-i<index>.mgbackup; a
// target adds its prefix.
func ObjectName(network string, unixMs int64, revision, index uint64) string {
	t := timeUTC(unixMs).Format("20060102T150405Z")
	return network + "-" + t + "-r" + strconv.FormatUint(revision, 10) + "-i" + strconv.FormatUint(index, 10) + ".mgbackup"
}

func timeUTC(unixMs int64) time.Time { return time.UnixMilli(unixMs).UTC() }
