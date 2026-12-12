package server

// The cluster side of the edge (release 0.22, plan 32 §4.3): each credential node publishes the bundle of the network
// to each attached edge, and polls the requests that the edge holds. The node checks each request itself: the edge is
// untrusted.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"crypto/ed25519"
	"github.com/coreos/go-oidc/v3/oidc"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/edge"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/textsafe"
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
		cfg.InsecureSkipVerify = true                               // the pin below replaces the web PKI
		cfg.VerifyConnection = func(cs tls.ConnectionState) error { // also for a resumed session (S-21)
			if len(cs.PeerCertificates) == 0 {
				return errors.New("edge: no certificate")
			}
			h := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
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
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxEdgeAnswer+1))
	if err == nil && len(out) > maxEdgeAnswer {
		err = fmt.Errorf("the answer is larger than %d bytes", maxEdgeAnswer)
	}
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
	if on, err := fsm.RequestAccessOn(ctx, s.cfg.State, n.id); err != nil {
		return nil, err
	} else if on {
		b.Methods = append(b.Methods, "request")
	}
	// The pre-filter of SCIM (release 0.23): the hashes of the tokens.
	rows, err := s.cfg.State.QueryContext(ctx, `SELECT t.token_hash FROM scim_tokens t JOIN idps i ON i.id = t.idp_id
		WHERE i.network_id = ? ORDER BY t.idp_id`, n.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return nil, err
		}
		b.ScimTokenHashes = append(b.ScimTokenHashes, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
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

// maxEdgeAnswer is the largest answer of the edge that a node reads (the edge sends at most 1 MiB of requests in
// one poll answer, S-267).
const maxEdgeAnswer = 4 << 20

// pollEdge takes the requests that the edge holds and answers them.
func (s *Server) pollEdge(ctx context.Context, a edgeAttachment) {
	c := edgeClient(a.spki)
	for ctx.Err() == nil {
		out, code, err := s.edgeCall(ctx, c, a, http.MethodPost, "poll", nil)
		resp := &edgev1.PollResponse{}
		if err == nil && (code != http.StatusOK || proto.Unmarshal(out, resp) != nil) {
			// S-267: the size and a short safe prefix, not the bytes of a client of the Internet.
			err = fmt.Errorf("HTTP %d, %d bytes: %s", code, len(out), textsafe.Clean(strings.TrimSpace(string(out[:min(len(out), 200)]))))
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
			// S-29 (SR-2026-12-02): the status of the answer call counts; a refusal of the edge (429, 5xx) gets two
			// more tries, and a lost answer is in the log.
			for try := 0; err == nil; try++ {
				var out []byte
				var code int
				out, code, err = s.edgeCall(ctx, c, a, http.MethodPost, "answer/"+r.GetId(), body)
				if err != nil || code < 300 {
					break
				}
				err = fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(out)))
				if try >= 2 || (code != http.StatusTooManyRequests && code < 500) {
					break
				}
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
					err = nil
				}
			}
			if err != nil {
				s.log.Warn("edge: the answer is lost", "edge", a.public, "request", r.GetId(), "error", err)
			}
		}
	}
}

// edgeRequest answers one request of the edge (an untrusted input: the node checks it).
func (s *Server) edgeRequest(ctx context.Context, a edgeAttachment, r *edgev1.RelayRequest) *edgev1.RelayAnswer {
	switch r.GetKind() {
	case "oidc-callback":
		return s.edgeCallback(ctx, r)
	case "backchannel-logout":
		return s.edgeLogout(ctx, r)
	case "scim":
		return s.edgeScim(ctx, r)
	}
	s.log.Info("edge: a request without a handler", "edge", a.public, "kind", r.GetKind())
	return &edgev1.RelayAnswer{Status: http.StatusNotFound, ContentType: "text/plain", Body: []byte("not available")}
}

func page(status int, text string) *edgev1.RelayAnswer {
	return &edgev1.RelayAnswer{Status: uint32(status), ContentType: "text/html",
		Body: []byte("<!doctype html><meta charset=\"utf-8\"><title>Magrathea</title><p>" + html.EscapeString(text) + "</p>\n")}
}

// edgeCallback keeps the code of the redirect of the flow web for the frontend (plan 32 §12.3): sealed to the
// credential key, by the hash of the state. The frontend completes the login with its challenge.
func (s *Server) edgeCallback(ctx context.Context, r *edgev1.RelayRequest) *edgev1.RelayAnswer {
	q, err := url.ParseQuery(r.GetQuery())
	if err != nil || q.Get("state") == "" || len(q.Get("state")) > 512 {
		return page(http.StatusBadRequest, "Magrathea: this is not a login of Magrathea.")
	}
	if e := q.Get("error"); e != "" {
		return page(http.StatusOK, "Magrathea: the IdP refused the login ("+textsafe.Clean(truncate(e, 100))+"). Start again on your device.")
	}
	code := q.Get("code")
	if code == "" || len(code) > 2048 {
		return page(http.StatusBadRequest, "Magrathea: the redirect has no code.")
	}
	h := sha256.Sum256([]byte(q.Get("state")))
	var idp string
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureFixes0231); err == nil && on {
		// S-11: only the callback of a begun web login (the begin recorded the hash of its state and its IdP); else
		// nothing is written.
		if err := s.cfg.State.QueryRowContext(ctx, `SELECT idp_id FROM oidc_web_codes WHERE state_hash = ? AND
			length(sealed) = 0 AND expires_ms > ?`, h[:], s.cfg.Now().UnixMilli()).Scan(&idp); err != nil {
			return page(http.StatusBadRequest, "Magrathea: no login of Magrathea waits for this answer. Start again on your device.")
		}
	} else if err := s.cfg.State.QueryRowContext(ctx, `SELECT i.id FROM idps i JOIN idp_clients c ON c.idp_id = i.id
		WHERE c.kind = 'web' ORDER BY i.name LIMIT 1`).Scan(&idp); err != nil {
		return page(http.StatusNotFound, "Magrathea: no IdP with a web client.")
	}
	sealed, err := credential.SealBytes(s.credentialPub(), []byte(code))
	if err != nil {
		return page(http.StatusInternalServerError, "Magrathea: an error of the server node.")
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_WEB_CODE,
		&raftv1.RecordWebCode{StateHash: h[:], IdpId: idp, SealedCode: sealed, TimeMs: s.cfg.Now().UnixMilli()})
	if err == nil {
		err = s.applyRetry(ctx, entry)
	}
	if err != nil && s.webCodeRecorded(ctx, h[:]) { // a retry after a write that went through
		err = nil
	}
	if err != nil {
		s.log.Info("edge: the code of the redirect is not recorded", "error", err)
		return page(http.StatusServiceUnavailable, "Magrathea: the network can not take the login now. Start again on your device.")
	}
	return page(http.StatusOK, "Magrathea: the login continues on your device. You can close this page.")
}

// applyRetry applies an entry; it tries again some times when the cluster can not take it now (a change of the leader:
// some hundred milliseconds), so that a browser at the edge does not get an error for a short election.
func (s *Server) applyRetry(ctx context.Context, entry []byte) error {
	var err error
	for i := range 4 {
		if err = s.apply(ctx, entry); connect.CodeOf(err) != connect.CodeUnavailable {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(i+1) * 250 * time.Millisecond):
		}
	}
	return err
}

// webCodeRecorded reports whether the state has the code of the web login with the hash of the state.
func (s *Server) webCodeRecorded(ctx context.Context, h []byte) bool {
	var n int
	err := s.cfg.State.QueryRowContext(ctx, `SELECT count(*) FROM oidc_web_codes WHERE state_hash = ? AND length(sealed) > 0`,
		h).Scan(&n)
	return err == nil && n > 0
}

// beginWeb records the hash of the state of a web login (S-11) before the browser goes to the IdP: the callback of
// the edge records a code only for it. Before release 0.23.1 on all nodes: nothing.
func (s *Server) beginWeb(ctx context.Context, idp, state string) error {
	if on, err := fsm.FeatureOn(ctx, s.cfg.State, fsm.FeatureFixes0231); err != nil || !on {
		return err
	}
	h := sha256.Sum256([]byte(state))
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_WEB_CODE,
		&raftv1.RecordWebCode{StateHash: h[:], IdpId: idp, Begin: true, TimeMs: s.cfg.Now().UnixMilli()})
	if err != nil {
		return err
	}
	return s.apply(ctx, entry)
}

// edgeLogout checks a logout token of an IdP (back-channel logout, plan 32 §12.3) and ends the sessions of its users.
func (s *Server) edgeLogout(ctx context.Context, r *edgev1.RelayRequest) *edgev1.RelayAnswer {
	bad := func(why string) *edgev1.RelayAnswer {
		s.log.Info("edge: a logout token is refused", "reason", why)
		return &edgev1.RelayAnswer{Status: http.StatusBadRequest, ContentType: "application/json",
			Body: []byte(`{"error":"invalid_request"}`)}
	}
	form, err := url.ParseQuery(string(r.GetBody()))
	raw := form.Get("logout_token")
	if err != nil || raw == "" {
		return bad("no logout_token")
	}
	// The issuer of the token selects the IdP; then the signature with the keys of that IdP.
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return bad("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var head struct {
		Iss string `json:"iss"`
	}
	if err != nil || json.Unmarshal(payload, &head) != nil || head.Iss == "" {
		return bad("no issuer")
	}
	n, err := s.network(ctx)
	if err != nil {
		return bad("network")
	}
	var idpID string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT id FROM idps WHERE network_id = ? AND issuer = ?`, n.id, head.Iss).
		Scan(&idpID); err != nil {
		return bad("an unknown issuer")
	}
	idp, err := s.loadIdp(ctx, "id", idpID)
	if err != nil || idp == nil {
		return bad("the IdP")
	}
	p, err := s.oidcProvider(ctx, idp)
	if err != nil {
		return &edgev1.RelayAnswer{Status: http.StatusServiceUnavailable, ContentType: "text/plain", Body: []byte("unavailable")}
	}
	lt, err := p.Verifier(&oidc.Config{SkipClientIDCheck: true, Now: s.cfg.Now}).VerifyLogout(s.oidcContext(ctx), raw)
	if err != nil {
		return bad(err.Error())
	}
	ours := false
	for _, c := range idp.clients {
		ours = ours || slices.Contains(lt.Audience, c.clientID)
	}
	if !ours {
		return bad("the audience is not a client of the IdP")
	}
	// The users of the account: by the claim sub of their logins (S-05), or by the key claim when it is sub.
	var users []string
	if lt.Subject != "" {
		users, err = column(ctx, s.cfg.State, `SELECT id FROM users WHERE idp_id = ?1 AND deleted_ms IS NULL AND (
				(?2 = 'sub' AND idp_key = ?3) OR id IN (SELECT user_id FROM idp_proofs WHERE idp_id = ?1 AND subject = ?3))
			ORDER BY id`, idp.id, idp.keyClaim, lt.Subject)
		if err != nil {
			return bad("the users")
		}
	}
	entry, err := nodeCommand(s.signer, s.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_LOGOUT, &raftv1.RecordLogout{
		IdpId: idp.id, Jti: lt.TokenID, ExpiresMs: lt.Expiry.UnixMilli(), UserIds: users, TimeMs: s.cfg.Now().UnixMilli()})
	if err == nil {
		err = s.apply(ctx, entry)
	}
	if connect.CodeOf(err) == connect.CodeFailedPrecondition {
		return bad("a replay")
	}
	if err != nil {
		return &edgev1.RelayAnswer{Status: http.StatusServiceUnavailable, ContentType: "text/plain", Body: []byte("unavailable")}
	}
	s.log.Info("back-channel logout", "idp", idp.name, "users", len(users))
	effect := "sessions"
	if set, err := fsm.LoadIdpSettings(ctx, s.cfg.State, idp.id); err == nil && set.GetLogoutEffect() != "" {
		effect = set.GetLogoutEffect()
	}
	for _, u := range users {
		s.audit(ctx, "idp:"+idp.name, auditLogout, u, map[string]any{"backchannel": true, "effect": effect})
	}
	if len(users) == 0 { // S-05: a logout token without a user of the network is visible
		s.log.Warn("edge: a logout token names no user", "idp", idp.name, "sub", truncate(textsafe.Clean(lt.Subject), 100),
			"sid", lt.SessionID != "")
		s.audit(ctx, "idp:"+idp.name, auditLogoutUnmatched, idp.id, map[string]any{"backchannel": true,
			"sub": truncate(textsafe.Clean(lt.Subject), 100)})
	}
	return &edgev1.RelayAnswer{Status: http.StatusOK, ContentType: "text/plain"}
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
