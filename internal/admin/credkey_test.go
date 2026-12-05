package admin

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"golang.org/x/crypto/curve25519"
)

// forgingDevice is the device of the owner behind a node that is not honest (S-157, A6): the node answers
// GetCredentialKey with its own key.
type forgingDevice struct {
	*Direct
	forged *[32]byte
}

type forgeTransport struct {
	next   http.RoundTripper
	forged *[32]byte
}

func (f forgeTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != apiv1connect.AuthServiceGetCredentialKeyProcedure {
		return f.next.RoundTrip(r)
	}
	srv := apiv1connect.NewAuthServiceHandler
	_, h := srv(forgeAuth{forged: f.forged})
	rec := &recorder{header: http.Header{}, code: http.StatusOK}
	h.ServeHTTP(rec, r)
	return &http.Response{StatusCode: rec.code, Header: rec.header, Body: io.NopCloser(bytes.NewReader(rec.body.Bytes())),
		Request: r, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}, nil
}

type recorder struct {
	header http.Header
	body   bytes.Buffer
	code   int
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *recorder) WriteHeader(code int)        { r.code = code }

type forgeAuth struct {
	apiv1connect.UnimplementedAuthServiceHandler
	forged *[32]byte
}

func (f forgeAuth) GetCredentialKey(context.Context, *connect.Request[apiv1.GetCredentialKeyRequest]) (*connect.Response[apiv1.GetCredentialKeyResponse], error) {
	return connect.NewResponse(&apiv1.GetCredentialKeyResponse{PublicKey: f.forged[:]}), nil
}

func (d *forgingDevice) Call(ctx context.Context, session string, fn func(h *http.Client, base string) error) error {
	return d.Direct.Call(ctx, session, func(h *http.Client, base string) error {
		next := h.Transport
		if next == nil {
			next = http.DefaultTransport
		}
		return fn(&http.Client{Transport: forgeTransport{next: next, forged: d.forged}, Timeout: h.Timeout}, base)
	})
}

// nodeCredentialKey reads the credential key of the node in dir.
func nodeCredentialKey(t *testing.T, dir string) (pub, priv *[32]byte) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		b, err := os.ReadFile(filepath.Join(dir, "keys", "credential.key"))
		if err == nil {
			blk, _ := pem.Decode(b)
			if blk != nil && len(blk.Bytes) == 32 {
				priv = new([32]byte)
				copy(priv[:], blk.Bytes)
				p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
				if err != nil {
					t.Fatal(err)
				}
				pub = new([32]byte)
				copy(pub[:], p)
				return pub, priv
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no credential key of the node: %v", err)
		}
	}
}

// TestCredentialKeyNotFromOneNode (S-157): a node that gives its own credential key does not get the secrets. The
// frontend encrypts only to the key of the statement of the voters, which the agent checked.
func TestCredentialKeyNotFromOneNode(t *testing.T) {
	n := ownerNode(t, nil)
	forgedPub, _, err := credential.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	direct := n.c.dev.(*Direct)
	c, err := New(context.Background(), &forgingDevice{Direct: direct, forged: forgedPub})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := nodeCredentialKey(t, n.dir)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var op *raftv1.Operation
	for {
		op, err = c.WebhookOp(ctx, "https://hooks.example.org/x", nil, []byte("0123456789abcdef0123"))
		if err == nil || ctx.Err() != nil || !strings.Contains(err.Error(), "statement") {
			break
		}
		time.Sleep(time.Second) // the first statement of the voters
	}
	if err != nil {
		t.Fatalf("WebhookOp: %v", err)
	}
	sealed := op.GetSetWebhook().GetSealedSecret()
	got, err := credential.OpenBytes(pub, priv, sealed)
	if err != nil || string(got) != "0123456789abcdef0123" {
		t.Fatalf("the secret is not sealed to the credential key of the network (sealed to the key of one node?): %v", err)
	}
}
