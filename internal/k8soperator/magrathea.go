package k8soperator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Magrathea is the part of the server nodes that the operator uses (a test replaces it).
type Magrathea interface {
	// GetCluster returns the cluster object, the publications and the waiting requests. keyIDs is the report of the
	// signing keys of the cluster (nil: no report).
	GetCluster(ctx context.Context, keyIDs []string) (*apiv1.K8SServiceGetClusterResponse, error)
	// Publish and Unpublish send a K8sRequest.
	Publish(ctx context.Context, p *raftv1.PublishService) error
	Unpublish(ctx context.Context, publicationID string) error
}

// sessionMargin: the operator makes a new session this time before the end of the old one.
const sessionMargin = 5 * time.Minute

// client calls K8sService on the server nodes: a session for a new key of the process (Login with the token), then
// the queries and the requests signed by the key (plan 56 §5.3). The key is only in memory.
type client struct {
	cfg  *Config
	pins [][]byte
	now  func() time.Time

	mu      sync.Mutex
	key     ed25519.PrivateKey
	session *signv1.Signed
	expires time.Time
	last    int64 // the time of the last request (later requests have a later time)
	next    int   // the endpoint that answered last
}

func newClient(cfg *Config) (*client, error) {
	pins, err := cfg.pins()
	if err != nil {
		return nil, err
	}
	return &client{cfg: cfg, pins: pins, now: time.Now}, nil
}

// errNode is an error of the node or of the connection: the next node can answer.
func errNode(err error) bool {
	switch connect.CodeOf(err) {
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeUnknown, connect.CodeInternal,
		connect.CodeAborted:
		return true
	}
	return false
}

// each calls fn on the endpoints in turn, from the endpoint that answered last, until one answers.
func (c *client) each(ctx context.Context, fn func(apiv1connect.K8SServiceClient) error) error {
	n := len(c.cfg.Network.Endpoints)
	c.mu.Lock()
	start := c.next
	c.mu.Unlock()
	var errs []error
	for i := range n {
		j := (start + i) % n
		url := c.cfg.Network.Endpoints[j]
		err := fn(apiv1connect.NewK8SServiceClient(apiclient.New(c.pins, nil, ""), url))
		if err == nil {
			c.mu.Lock()
			c.next = j
			c.mu.Unlock()
			return nil
		}
		if !errNode(err) {
			return err
		}
		errs = append(errs, fmt.Errorf("%s: %w", url, err))
	}
	return errors.Join(errs...)
}

// login makes a session for a new key when there is none or it ends soon.
func (c *client) login(ctx context.Context, force bool) (*signv1.Signed, sign.Signer, error) {
	c.mu.Lock()
	if !force && c.session != nil && c.now().Add(sessionMargin).Before(c.expires) {
		s, k := c.session, c.key
		c.mu.Unlock()
		return s, sign.NewEd25519Signer(k), nil
	}
	c.mu.Unlock()
	tok, err := os.ReadFile(c.cfg.TokenFile)
	if err != nil {
		return nil, nil, fmt.Errorf("the ServiceAccount token: %w", err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	var session *signv1.Signed
	err = c.each(ctx, func(k apiv1connect.K8SServiceClient) error {
		res, err := k.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: c.cfg.Cluster,
			Token: strings.TrimSpace(string(tok)), PublicKey: pub}))
		if err != nil {
			return err
		}
		session = res.Msg.GetSession()
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("the login: %w", err)
	}
	body := &signv1.K8SSession{}
	if err := proto.Unmarshal(session.GetBody(), body); err != nil {
		return nil, nil, fmt.Errorf("the session: %w", err)
	}
	c.mu.Lock()
	c.key, c.session, c.expires = key, session, time.UnixMilli(body.GetExpiresMs())
	c.mu.Unlock()
	return session, sign.NewEd25519Signer(key), nil
}

// withSession calls fn with the session; when a node refuses the session (it ended, or the node was restored), it
// makes a new session and calls fn again.
func (c *client) withSession(ctx context.Context, fn func(*signv1.Signed, sign.Signer) error) error {
	s, k, err := c.login(ctx, false)
	if err != nil {
		return err
	}
	err = fn(s, k)
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		return err
	}
	if s, k, err = c.login(ctx, true); err != nil {
		return err
	}
	return fn(s, k)
}

func (c *client) GetCluster(ctx context.Context, keyIDs []string) (*apiv1.K8SServiceGetClusterResponse, error) {
	var out *apiv1.K8SServiceGetClusterResponse
	err := c.withSession(ctx, func(s *signv1.Signed, k sign.Signer) error {
		q, err := sign.SignMessage(sign.PurposeK8sQuery, &apiv1.K8SClusterQuery{Version: 1, NetworkId: c.cfg.Network.ID,
			ClusterId: c.cfg.Cluster, TimeMs: c.now().UnixMilli(), KeyIds: keyIDs}, k)
		if err != nil {
			return err
		}
		return c.each(ctx, func(kc apiv1connect.K8SServiceClient) error {
			res, err := kc.GetCluster(ctx, connect.NewRequest(&apiv1.K8SServiceGetClusterRequest{Session: s, Query: q}))
			if err != nil {
				return err
			}
			out = res.Msg
			return nil
		})
	})
	return out, err
}

func (c *client) submit(ctx context.Context, r *raftv1.K8SRequest) error {
	return c.withSession(ctx, func(s *signv1.Signed, k sign.Signer) error {
		c.mu.Lock()
		t := max(c.now().UnixMilli(), c.last+1)
		c.last = t
		c.mu.Unlock()
		r.Version, r.NetworkId, r.ClusterId, r.TimeMs = 1, c.cfg.Network.ID, c.cfg.Cluster, t
		signed, err := sign.SignMessage(sign.PurposeK8sRequest, r, k)
		if err != nil {
			return err
		}
		return c.each(ctx, func(kc apiv1connect.K8SServiceClient) error {
			_, err := kc.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: s, Request: signed}))
			return err
		})
	})
}

func (c *client) Publish(ctx context.Context, p *raftv1.PublishService) error {
	return c.submit(ctx, &raftv1.K8SRequest{Change: &raftv1.K8SRequest_Publish{Publish: p}})
}

func (c *client) Unpublish(ctx context.Context, id string) error {
	return c.submit(ctx, &raftv1.K8SRequest{Change: &raftv1.K8SRequest_Unpublish{
		Unpublish: &raftv1.UnpublishService{PublicationId: id}}})
}
