package server

// The cluster side of the edge (release 0.22, plan 32 §4.3): each credential node publishes the bundle of the network
// to each attached edge, and polls the requests that the edge holds. The node checks each request itself: the edge is
// untrusted.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"crypto/ed25519"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	"github.com/scm2342/magrathea/internal/edge"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// The pace of the relay.
const (
	edgePublishEvery = time.Minute
	edgeReconcile    = 30 * time.Second
	edgeDescriptor   = 30 * 24 * time.Hour // the validity of the discovery descriptor (published each minute)
	edgeRetry        = 10 * time.Second
)

// edgeAttachment is a row of edge_attachments, with the parts of its URLs.
type edgeAttachment struct {
	public, relay, host, network string
	spki                         []byte
}

func (a edgeAttachment) key() string { return a.public + "|" + a.relay + "|" + string(a.spki) }

// parseAttachment reads the host and the network of the public URL, and the base of the relay.
func parseAttachment(public, relay string, spki []byte) (edgeAttachment, error) {
	u, err := url.Parse(public)
	if err != nil {
		return edgeAttachment{}, err
	}
	i := strings.LastIndex(u.Path, "/n/")
	if i < 0 {
		return edgeAttachment{}, fmt.Errorf("edge: the public URL %s has no /n/<network>", public)
	}
	a := edgeAttachment{public: public, relay: relay, host: u.Hostname(), network: u.Path[i+3:], spki: spki}
	if a.relay == "" {
		a.relay = u.Scheme + "://" + u.Host
	}
	return a, nil
}

// edgeClient is the HTTPS client to an edge: the web PKI, or only the pin of the SPKI of its TLS key.
func edgeClient(spki []byte) *http.Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(spki) == 32 {
		cfg.InsecureSkipVerify = true // the pin below replaces the web PKI
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("edge: no certificate")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
			if !bytes.Equal(h[:], spki) {
				return errors.New("edge: the TLS key is not the pinned key")
			}
			return nil
		}
	}
	return &http.Client{Timeout: 70 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
}

// edgeRelays are the running relays of this node, by attachment.
type edgeRelays struct {
	mu      sync.Mutex
	running map[string]context.CancelFunc
}

// RunEdges publishes to and polls the attached edges until ctx ends (only on a credential node; plan 32 §4.3).
func (s *Server) RunEdges(ctx context.Context) {
	t := time.NewTicker(edgeReconcile)
	defer t.Stop()
	for {
		s.reconcileEdges(ctx)
		select {
		case <-ctx.Done():
			s.edges.mu.Lock()
			for _, c := range s.edges.running {
				c()
			}
			s.edges.mu.Unlock()
			return
		case <-t.C:
		}
	}
}

func (s *Server) reconcileEdges(ctx context.Context) {
	want := map[string]edgeAttachment{}
	if pub, priv := s.credentialKey(); pub != nil && priv != nil {
		rows, err := s.cfg.State.QueryContext(ctx, `SELECT public_url, relay_url, spki FROM edge_attachments ORDER BY public_url`)
		if err != nil {
			return
		}
		for rows.Next() {
			var public, relay string
			var spki []byte
			if rows.Scan(&public, &relay, &spki) != nil {
				continue
			}
			a, err := parseAttachment(public, relay, spki)
			if err != nil {
				s.log.Warn("edge attachment", "url", public, "error", err)
				continue
			}
			want[a.key()] = a
		}
		rows.Close()
	}
	s.edges.mu.Lock()
	defer s.edges.mu.Unlock()
	if s.edges.running == nil {
		s.edges.running = map[string]context.CancelFunc{}
	}
	for k, c := range s.edges.running {
		if _, ok := want[k]; !ok {
			c()
			delete(s.edges.running, k)
		}
	}
	for k, a := range want {
		if _, ok := s.edges.running[k]; ok {
			continue
		}
		actx, cancel := context.WithCancel(ctx)
		s.edges.running[k] = cancel
		go s.publishEdge(actx, a)
		go s.pollEdge(actx, a)
	}
}

// edgeCall is a signed request of this node to the relay API of the edge.
func (s *Server) edgeCall(ctx context.Context, c *http.Client, a edgeAttachment, method, op string, body []byte) ([]byte, int, error) {
	path := edge.RelayPrefix + a.host + "/" + a.network + "/" + op
	full := a.relay + path
	h, err := sign.SignRequest(s.signer, method, path, edge.RelayNode(a.host, a.network), "", body, s.cfg.Now(), nil)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, method, full, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set(sign.RequestHeaderName, h)
	req.Header.Set("Content-Type", "application/x-protobuf")
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return out, resp.StatusCode, err
}

// edgeBundle makes the bundle of the network for the attachment, signed by this node.
func (s *Server) edgeBundle(ctx context.Context, a edgeAttachment) ([]byte, error) {
	chain, err := s.currentChain(ctx)
	if err != nil {
		return nil, err
	}
	n, err := s.network(ctx)
	if err != nil {
		return nil, err
	}
	var fp []byte
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT body_hash FROM manifests WHERE version = 1`).Scan(&fp); err != nil {
		return nil, err
	}
	idps, err := column(ctx, s.cfg.State, `SELECT name FROM idps WHERE network_id = ? ORDER BY name`, n.id)
	if err != nil {
		return nil, err
	}
	b := &edgev1.Bundle{Version: 1, Network: a.network, Revision: uint64(s.cfg.Now().UnixMilli()), Manifests: chain.Signed(0),
		Display: n.name, IssuerNodeId: s.cfg.NodeID}
	idp := ""
	if len(idps) > 0 {
		b.Methods, idp = append(b.Methods, "oidc"), idps[0]
	}
	pin, err := tlspin.Pin(ed25519.PublicKey(s.signer.Public().Key))
	if err != nil {
		return nil, err
	}
	sd, err := joindesc.Make(joindesc.Params{NetworkName: n.name, Fingerprint: fp, Endpoints: s.apiEndpoints(ctx),
		Pins: [][]byte{pin}, Expires: s.cfg.Now().Add(edgeDescriptor), IssuerNodeID: s.cfg.NodeID, Idp: idp}, s.signer,
		s.cfg.NodeCert)
	if err != nil {
		return nil, err
	}
	if b.JoinDescriptor, err = joindesc.EncodeText(sd); err != nil {
		return nil, err
	}
	signed, err := sign.SignMessage(sign.PurposeEdgeBundle, b, s.signer)
	if err != nil {
		return nil, err
	}
	return proto.Marshal(signed)
}

// publishEdge publishes the bundle each minute.
func (s *Server) publishEdge(ctx context.Context, a edgeAttachment) {
	c := edgeClient(a.spki)
	for {
		body, err := s.edgeBundle(ctx, a)
		if err == nil {
			var code int
			var out []byte
			out, code, err = s.edgeCall(ctx, c, a, http.MethodPut, "bundle", body)
			if err == nil && code != http.StatusNoContent && code != http.StatusConflict {
				err = fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(out)))
			}
		}
		if err != nil && ctx.Err() == nil {
			s.log.Warn("edge: the bundle is not published", "edge", a.public, "error", err)
			s.metrics.alerts.WithLabelValues("edge_publish").Inc()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(edgePublishEvery):
		}
	}
}

// pollEdge takes the requests that the edge holds and answers them.
func (s *Server) pollEdge(ctx context.Context, a edgeAttachment) {
	c := edgeClient(a.spki)
	for ctx.Err() == nil {
		out, code, err := s.edgeCall(ctx, c, a, http.MethodPost, "poll", nil)
		resp := &edgev1.PollResponse{}
		if err == nil && (code != http.StatusOK || proto.Unmarshal(out, resp) != nil) {
			err = fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(out)))
		}
		if err != nil {
			if ctx.Err() == nil {
				s.log.Info("edge: the poll failed", "edge", a.public, "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(edgeRetry):
			}
			continue
		}
		for _, r := range resp.GetRequests() {
			ans := s.edgeRequest(ctx, a, r)
			body, err := proto.Marshal(ans)
			if err == nil {
				_, _, err = s.edgeCall(ctx, c, a, http.MethodPost, "answer/"+r.GetId(), body)
			}
			if err != nil {
				s.log.Info("edge: the answer failed", "edge", a.public, "request", r.GetId(), "error", err)
			}
		}
	}
}

// edgeRequest answers one request of the edge (an untrusted input). The kinds come in the steps (c) and (d).
func (s *Server) edgeRequest(_ context.Context, a edgeAttachment, r *edgev1.RelayRequest) *edgev1.RelayAnswer {
	s.log.Info("edge: a request without a handler", "edge", a.public, "kind", r.GetKind())
	return &edgev1.RelayAnswer{Status: http.StatusNotFound, ContentType: "text/plain", Body: []byte("not available")}
}

// ListEdges returns the attachments of the network (plan 32 §4.4).
func (a *adminService) ListEdges(ctx context.Context, _ *connect.Request[apiv1.ListEdgesRequest]) (*connect.Response[apiv1.ListEdgesResponse], error) {
	if _, err := a.s.caller(ctx, readRoles); err != nil {
		return nil, err
	}
	rows, err := a.s.cfg.State.QueryContext(ctx, `SELECT public_url, relay_url, spki FROM edge_attachments ORDER BY public_url`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	resp := &apiv1.ListEdgesResponse{}
	for rows.Next() {
		e := &apiv1.EdgeAttachment{}
		if err := rows.Scan(&e.PublicUrl, &e.RelayUrl, &e.Spki); err != nil {
			return nil, err
		}
		resp.Edges = append(resp.Edges, e)
	}
	return connect.NewResponse(resp), rows.Err()
}
