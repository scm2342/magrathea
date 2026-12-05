package egress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestEgressAddrRule (ADR-0068 P-10, plan 44 §3.6): the rule of the addresses of the webhook and of the targets.
func TestEgressAddrRule(t *testing.T) {
	for a, want := range map[string]bool{"192.0.2.10": true, "10.1.2.3": true, "192.168.1.20": true, "2001:db8::1": true,
		"100.64.0.1": true, "127.0.0.1": false, "::1": false, "169.254.169.254": false, "fe80::1": false, "0.0.0.0": false,
		"::": false, "224.0.0.1": false, "ff02::1": false, "::ffff:127.0.0.1": false, "::ffff:169.254.1.1": false} {
		if got := AddrPermitted(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v, want %v", a, got, want)
		}
	}
	// The client refuses a loopback receiver at the connection (after DNS), unless a test permits it.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	err := do(Client(Options{Timeout: 5 * time.Second}), mustReq(t, http.MethodGet, srv.URL))
	if !errors.Is(err, ErrAddr) || Reason(err) != ReasonRefused {
		t.Errorf("loopback: %v (%s)", err, Reason(err))
	}
}

func mustReq(t *testing.T, method, url string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestSigV4 checks the signature against the test vectors of AWS: get-vanilla of the SigV4 test suite, and the
// examples of the S3 documentation (PUT Object and GET Object of examplebucket).
func TestSigV4(t *testing.T) {
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	r := mustReq(t, http.MethodGet, "https://example.amazonaws.com/")
	empty := sha256.Sum256(nil)
	SignV4(r, hex.EncodeToString(empty[:]), "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", at)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, " +
		"Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := r.Header.Get("Authorization"); got != want {
		t.Errorf("get-vanilla:\n got %s\nwant %s", got, want)
	}

	s3at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	const key, secret = "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	body := []byte("Welcome to Amazon S3.")
	sum := sha256.Sum256(body)
	put := mustReq(t, http.MethodPut, "https://examplebucket.s3.amazonaws.com/test%24file.text")
	put.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
	put.Header.Set("X-Amz-Storage-Class", "REDUCED_REDUNDANCY")
	put.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	SignV4(put, hex.EncodeToString(sum[:]), key, secret, "us-east-1", "s3", s3at)
	if got := put.Header.Get("Authorization"); !strings.HasSuffix(got,
		"SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, "+
			"Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd") {
		t.Errorf("PUT Object: %s", got)
	}
	get := mustReq(t, http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt")
	get.Header.Set("Range", "bytes=0-9")
	get.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(empty[:]))
	SignV4(get, hex.EncodeToString(empty[:]), key, secret, "us-east-1", "s3", s3at)
	if got := get.Header.Get("Authorization"); !strings.HasSuffix(got,
		"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") {
		t.Errorf("GET Object: %s", got)
	}
}

// target is a TLS test server that records the requests; answer gives the status of each one.
type target struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []*http.Request
	bodies [][]byte
	answer func(*http.Request) int
}

func newTarget(t *testing.T, answer func(*http.Request) int) (*target, *http.Client) {
	tg := &target{answer: answer}
	tg.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		tg.mu.Lock()
		tg.reqs, tg.bodies = append(tg.reqs, r), append(tg.bodies, b)
		tg.mu.Unlock()
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "11")
		}
		w.WriteHeader(tg.answer(r))
		_, _ = w.Write(bytes.Repeat([]byte("x"), 1<<20)) // a large answer: the client reads at most MaxAnswer
	}))
	t.Cleanup(tg.Close)
	pool := tg.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	return tg, Client(Options{Roots: pool, Timeout: 10 * time.Second, AllowLoopback: true})
}

// TestS3Put (plan 44 §3.6): the signed PutObject with the checksums and If-None-Match; no redirect is followed; the
// answers give the fixed reasons.
func TestS3Put(t *testing.T) {
	code := http.StatusOK
	tg, c := newTarget(t, func(*http.Request) int { return code })
	s3 := S3{Endpoint: tg.URL, Region: "eu-central-1", Bucket: "backups", AccessKey: "AKIA", Secret: "secret"}
	body := []byte("the backup file")
	if err := s3.Put(context.Background(), c, "magrathea/home-x.mgbackup", body, time.Now()); err != nil {
		t.Fatal(err)
	}
	r := tg.reqs[0]
	sum := sha256.Sum256(body)
	if r.Method != http.MethodPut || r.URL.Path != "/backups/magrathea/home-x.mgbackup" || r.Header.Get("If-None-Match") != "*" ||
		r.Header.Get("X-Amz-Checksum-Sha256") != base64.StdEncoding.EncodeToString(sum[:]) ||
		r.Header.Get("Content-Md5") == "" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIA/") ||
		strings.Contains(r.Header.Get("Authorization"), "secret") || !bytes.Equal(tg.bodies[0], body) {
		t.Fatalf("the request: %s %s %v", r.Method, r.URL, r.Header)
	}
	for c2, want := range map[int]string{http.StatusForbidden: ReasonAuth, http.StatusPreconditionFailed: ReasonRefused,
		http.StatusServiceUnavailable: ReasonServer, http.StatusRequestEntityTooLarge: ReasonSize,
		http.StatusTemporaryRedirect: ReasonRefused} {
		code = c2
		if err := s3.Put(context.Background(), c, "k", body, time.Now()); Reason(err) != want {
			t.Errorf("%d: %v, want %s", c2, err, want)
		}
	}
	code = http.StatusOK
	if n, err := s3.Head(context.Background(), c, "k", time.Now()); err != nil || n != 11 {
		t.Errorf("head: %d %v", n, err)
	}
	code = http.StatusNotFound
	if _, err := s3.Head(context.Background(), c, "k", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Errorf("head of a missing object: %v", err)
	}
	// Without the CA of the target: tls.
	if err := s3.Put(context.Background(), Client(Options{Timeout: 5 * time.Second, AllowLoopback: true}), "k", body, time.Now()); Reason(err) != ReasonTLS {
		t.Errorf("an unknown CA: %v", err)
	}
	// No answer: connect.
	s3.Endpoint = "https://127.0.0.1:1"
	if err := s3.Put(context.Background(), c, "k", body, time.Now()); Reason(err) != ReasonConnect {
		t.Errorf("no answer: %v", err)
	}
}

// TestWebDAVPut (plan 44 §3.6): PUT with basic authentication and If-None-Match: *; an existing file is refused.
func TestWebDAVPut(t *testing.T) {
	tg, c := newTarget(t, func(r *http.Request) int {
		if u, p, ok := r.BasicAuth(); !ok || u != "mg" || p != "pw" {
			return http.StatusUnauthorized
		}
		if r.URL.Path == "/dav/exists.mgbackup" {
			return http.StatusPreconditionFailed
		}
		return http.StatusCreated
	})
	dav := WebDAV{URL: tg.URL + "/dav/", User: "mg", Password: "pw"}
	if err := dav.Put(context.Background(), c, "home-x.mgbackup", []byte("data")); err != nil {
		t.Fatal(err)
	}
	if r := tg.reqs[0]; r.Method != http.MethodPut || r.URL.Path != "/dav/home-x.mgbackup" || r.Header.Get("If-None-Match") != "*" {
		t.Fatalf("the request: %s %s %v", r.Method, r.URL, r.Header)
	}
	if err := dav.Put(context.Background(), c, "exists.mgbackup", []byte("data")); Reason(err) != ReasonRefused {
		t.Errorf("an existing file: %v", err)
	}
	dav.Password = "wrong"
	if err := dav.Put(context.Background(), c, "x.mgbackup", []byte("data")); Reason(err) != ReasonAuth {
		t.Errorf("a wrong password: %v", err)
	}
}

// TestSpool (plan 44 §3.6): the file appears complete (rename) with the mode 0640; the folder keeps the newest 7
// files of the network; other files stay; a missing folder is refused.
func TestSpool(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other-20260101T000000Z-r1-i1.mgbackup")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 9 {
		name := ObjectName("home", time.Date(2026, 12, 1+i, 2, 0, 0, 0, time.UTC).UnixMilli(), uint64(800+i), uint64(9000+i))
		if err := WriteSpool(dir, name, "home-", []byte("data")); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 8 || names[0] != "home-20261203T020000Z-r802-i9002.mgbackup" || names[7] != filepath.Base(other) {
		t.Fatalf("the spool: %v", names)
	}
	st, _ := os.Stat(filepath.Join(dir, names[0]))
	if st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode())
	}
	if err := WriteSpool(filepath.Join(dir, "missing"), names[0], "home-", nil); Reason(err) != ReasonRefused {
		t.Errorf("a missing folder: %v", err)
	}
	if err := WriteSpool(dir, "../x.mgbackup", "", nil); Reason(err) != ReasonRefused {
		t.Errorf("a path: %v", err)
	}
}
