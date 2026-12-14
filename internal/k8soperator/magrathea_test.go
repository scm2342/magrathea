package k8soperator

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// fakeK8sService is K8sService of a node: it checks the signatures of the session key and the times of the requests.
type fakeK8sService struct {
	apiv1connect.UnimplementedK8SServiceHandler
	node sign.Signer

	mu       sync.Mutex
	logins   int
	tokens   []string
	keys     map[string]bool // the session keys
	lastTime int64
	refuse   int // refuse so many sessions with Unauthenticated (the node was restored)
	queries  []*apiv1.K8SClusterQuery
	requests []*raftv1.K8SRequest
}

func (f *fakeK8sService) Login(_ context.Context, r *connect.Request[apiv1.K8SServiceLoginRequest]) (*connect.Response[apiv1.K8SServiceLoginResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins++
	f.tokens = append(f.tokens, r.Msg.GetToken())
	if r.Msg.GetClusterId() != "k8c_1" || len(r.Msg.GetPublicKey()) != ed25519.PublicKeySize {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("bad login"))
	}
	f.keys[string(r.Msg.GetPublicKey())] = true
	s, err := sign.SignMessage(sign.PurposeK8sSession, &signv1.K8SSession{Version: 1, ClusterId: "k8c_1",
		PublicKey: r.Msg.GetPublicKey(), ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}, f.node)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.K8SServiceLoginResponse{Session: s}), nil
}

// check verifies the session and the signature of its key on the body.
func (f *fakeK8sService) check(session, body *signv1.Signed, p sign.Purpose) error {
	s := &signv1.K8SSession{}
	if err := proto.Unmarshal(session.GetBody(), s); err != nil {
		return err
	}
	if f.refuse > 0 {
		f.refuse--
		return connect.NewError(connect.CodeUnauthenticated, errors.New("the session is not known"))
	}
	if !f.keys[string(s.GetPublicKey())] {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("another key"))
	}
	return sign.VerifyAll(p, body, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: s.GetPublicKey()})
}

func (f *fakeK8sService) GetCluster(_ context.Context, r *connect.Request[apiv1.K8SServiceGetClusterRequest]) (*connect.Response[apiv1.K8SServiceGetClusterResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.check(r.Msg.GetSession(), r.Msg.GetQuery(), sign.PurposeK8sQuery); err != nil {
		return nil, err
	}
	q := &apiv1.K8SClusterQuery{}
	_ = proto.Unmarshal(r.Msg.GetQuery().GetBody(), q)
	f.queries = append(f.queries, q)
	return connect.NewResponse(&apiv1.K8SServiceGetClusterResponse{Cluster: &raftv1.PutK8SCluster{Id: "k8c_1"}}), nil
}

func (f *fakeK8sService) Submit(_ context.Context, r *connect.Request[apiv1.K8SServiceSubmitRequest]) (*connect.Response[apiv1.K8SServiceSubmitResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.check(r.Msg.GetSession(), r.Msg.GetRequest(), sign.PurposeK8sRequest); err != nil {
		return nil, err
	}
	q := &raftv1.K8SRequest{}
	_ = proto.Unmarshal(r.Msg.GetRequest().GetBody(), q)
	if q.GetTimeMs() <= f.lastTime {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("K8sRequest: not later than the last request"))
	}
	f.lastTime = q.GetTimeMs()
	f.requests = append(f.requests, q)
	return connect.NewResponse(&apiv1.K8SServiceSubmitResponse{}), nil
}

// TestClient (plan 56 §5.3): the client logs in with the token and a new key, signs the queries and the requests with
// it, tries the next node when a node does not answer, logs in again when a node refuses the session, and gives each
// request a later time.
func TestClient(t *testing.T) {
	node, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	_, tlsKey, _ := ed25519.GenerateKey(nil)
	cert, pin, err := tlspin.Certificate(tlsKey, "node", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeK8sService{node: node, keys: map[string]bool{}}
	mux := http.NewServeMux()
	mux.Handle(apiv1connect.NewK8SServiceHandler(f))
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = tlspin.ServerConfig(cert)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	// A node that does not answer: a closed port.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "https://" + l.Addr().String()
	l.Close()

	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("token-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Cluster: "k8c_1", TokenFile: tok}
	cfg.Network.ID, cfg.Network.Endpoints, cfg.Network.Pins = "net_1", []string{dead, srv.URL}, []string{hex.EncodeToString(pin)}
	c, err := newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.GetCluster(ctx, []string{"k1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetCluster(ctx, nil); err != nil {
		t.Fatal(err)
	}
	fixed := time.Now()
	c.now = func() time.Time { return fixed } // the same clock: the requests still get later times
	if err := c.Publish(ctx, &raftv1.PublishService{Id: "k8p_1"}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.refuse = 1
	f.mu.Unlock()
	if err := c.Unpublish(ctx, "k8p_1"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.logins != 2 || f.tokens[0] != "token-1" {
		t.Errorf("logins %d, tokens %v", f.logins, f.tokens)
	}
	if len(f.queries) != 2 || len(f.queries[0].GetKeyIds()) != 1 || f.queries[1].GetKeyIds() != nil ||
		f.queries[0].GetNetworkId() != "net_1" || f.queries[0].GetClusterId() != "k8c_1" || f.queries[0].GetVersion() != 1 {
		t.Errorf("queries %v", f.queries)
	}
	if len(f.requests) != 2 || f.requests[0].GetPublish().GetId() != "k8p_1" ||
		f.requests[1].GetUnpublish().GetPublicationId() != "k8p_1" || f.requests[1].GetTimeMs() <= f.requests[0].GetTimeMs() {
		t.Errorf("requests %v", f.requests)
	}

	// A wrong pin: no node answers.
	cfg2 := *cfg
	cfg2.Network.Pins = []string{hex.EncodeToString(make([]byte, 32))}
	cfg2.Network.Endpoints = []string{srv.URL}
	c2, _ := newClient(&cfg2)
	if _, err := c2.GetCluster(ctx, nil); err == nil {
		t.Error("a node with another TLS key answered")
	}
}
