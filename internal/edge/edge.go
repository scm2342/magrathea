package edge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/qrtext"
	"github.com/scm2342/magrathea/internal/ratelimit"
	"github.com/scm2342/magrathea/internal/sign"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"google.golang.org/protobuf/proto"
)

// The relay (plan 32 §4.3).
const (
	RelayPrefix  = "/edge/v1/"
	maxPoll      = 55 * time.Second
	requestLease = 10 * time.Second
	maxBundle    = 1 << 20
	protoType    = "application/x-protobuf"
	// S-267 (SR-2026-12-12): a node reads at most 4 MiB of a poll answer. The path and the query of a relayed
	// request have a limit (HTTP 414), and one poll answer has at most maxPollAnswer (always one request; the rest
	// keeps its open lease for the next poll). MaxBody is the largest limits.body.
	maxRelayURL   = 8 << 10
	maxPollAnswer = 1 << 20
	MaxBody       = 1 << 20
)

// RelayNode is the node name of the signed requests of the nodes for an attachment (plans/16: the field d): a
// request for one attachment is not valid for another.
func RelayNode(host, network string) string { return "edge:" + host + "/" + network }

// Edge is the server of the edge.
type Edge struct {
	cfg   *Config
	log   *slog.Logger
	now   func() time.Time
	limit *ratelimit.Bucket
	// blocked: the addresses whose relay calls failed too often, until when (S-29; e.mu).
	blocked map[string]time.Time
	mu      sync.Mutex
	nets    map[string]*network // host/network
	certs   map[string]cachedCert
	peers   *peers // more replicas (ADR-0064); nil: one replica
	started time.Time
}

type network struct {
	att      *Attachment
	verifier *sign.RequestVerifier
	bundle   *edgev1.Bundle
	signed   *signv1.Signed
	chain    *manifest.Chain
	waiting  map[string]*pending
	order    []string
	wake     chan struct{}
	polls    int // the polls of nodes that wait in this replica (ADR-0064)
}

type pending struct {
	req    *edgev1.RelayRequest
	leased time.Time  // until: another node can take it after this time
	holder sign.KeyID // the node of the lease: only it answers (S-06)
	answer chan *edgev1.RelayAnswer
	// ADR-0064: origin is the peer address of the replica of a request of a peer ("": a request of this replica), and
	// until the end of the lease there; peer is the replica that holds the lease of a request of this replica.
	origin string
	until  time.Time
	peer   string
}

// New makes the edge from its configuration.
func New(cfg *Config, log *slog.Logger) (*Edge, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	e := &Edge{cfg: cfg, log: log, now: time.Now, started: time.Now(), nets: map[string]*network{}, certs: map[string]cachedCert{},
		limit:   &ratelimit.Bucket{Burst: cfg.Limits.Burst, Every: time.Duration(float64(time.Second) / cfg.Limits.Rate)},
		blocked: map[string]time.Time{}}
	for i := range cfg.Networks {
		a := &cfg.Networks[i]
		v, err := sign.NewRequestVerifier(sign.RequestVerifierConfig{Node: RelayNode(a.Host, a.Network)})
		if err != nil {
			return nil, err
		}
		e.nets[a.Host+"/"+a.Network] = &network{att: a, verifier: v, waiting: map[string]*pending{}, wake: make(chan struct{})}
	}
	p, err := newPeers(cfg.Peers)
	if err != nil {
		return nil, err
	}
	if p != nil {
		p.refresh(cfg.Peers) // the first addresses at once; ServePeers refreshes them
	}
	e.peers = p
	return e, nil
}

func (e *Edge) network(host, name string) *network {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.nets[host+"/"+name]
}

// ---- The relay API (/edge/v1/<host>/<network>/…)

// RelayHandler serves the relay API.
func (e *Edge) RelayHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT "+RelayPrefix+"{host}/{network}/bundle", e.putBundle)
	mux.HandleFunc("POST "+RelayPrefix+"{host}/{network}/poll", e.poll)
	mux.HandleFunc("POST "+RelayPrefix+"{host}/{network}/answer/{id}", e.answer)
	return mux
}

// relayNode reports whether the node of the manifest m can use the relay API: a credential node when the manifest
// has the credential nodes (S-10, release 0.26, ADR-0058), else each node (a manifest from before).
func relayNode(m *signv1.Manifest, n *signv1.ManifestNode) bool {
	return !m.GetCredentialRoles() || n.GetCredential()
}

// nodeKeys are the API keys of the nodes of a manifest that can use the relay API.
func nodeKeys(m *signv1.Manifest) map[sign.KeyID]sign.PublicKey {
	out := map[sign.KeyID]sign.PublicKey{}
	for _, n := range m.GetNodes() {
		if !relayNode(m, n) {
			continue
		}
		k := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: n.GetApiPubkey()}
		out[k.ID()] = k
	}
	return out
}

// readSigned reads the body and checks the signed request of a node of the chain.
func (e *Edge) readSigned(w http.ResponseWriter, r *http.Request, n *network, chain *manifest.Chain, body []byte) bool {
	_, ok := e.readSignedBy(w, r, n, chain, body)
	return ok
}

// readSignedBy is readSigned; it returns the key of the node.
func (e *Edge) readSignedBy(w http.ResponseWriter, r *http.Request, n *network, chain *manifest.Chain, body []byte) (sign.KeyID, bool) {
	if chain == nil {
		http.Error(w, "no bundle of the network yet", http.StatusForbidden)
		return sign.KeyID{}, false
	}
	keys := nodeKeys(chain.Current())
	h, err := n.verifier.Verify(r.Header.Get(sign.RequestHeaderName), r.Method, r.URL.Path, body,
		func(id sign.KeyID) (sign.PublicKey, bool) { k, ok := keys[id]; return k, ok })
	if err != nil {
		e.log.Info("relay request refused", "network", n.att.Network, "path", r.URL.Path, "error", err)
		http.Error(w, "not a node of the network", http.StatusForbidden)
		return sign.KeyID{}, false
	}
	return h.KeyID, true
}

func readBody(r *http.Request, limit int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, errors.New("the body is too large")
	}
	return b, nil
}

// putBundle keeps a newer bundle: its chain starts at the fingerprint of the attachment, a node of its current
// manifest signed it and the request.
func (e *Edge) putBundle(w http.ResponseWriter, r *http.Request) { e.storeBundle(w, r, true) }

// storeBundle checks and keeps a bundle; fromNode: the signed request of a node (its signature is checked, and the
// bundle goes to the peers); else a bundle of a peer (ADR-0064: the signature of the bundle and its chain only).
func (e *Edge) storeBundle(w http.ResponseWriter, r *http.Request, fromNode bool) {
	n := e.network(r.PathValue("host"), r.PathValue("network"))
	if n == nil {
		http.NotFound(w, r)
		return
	}
	body, err := readBody(r, maxBundle)
	if err != nil {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	signed := &signv1.Signed{}
	b := &edgev1.Bundle{}
	if proto.Unmarshal(body, signed) != nil || proto.Unmarshal(signed.GetBody(), b) != nil || len(b.GetManifests()) == 0 ||
		b.GetVersion() != 1 || b.GetNetwork() != n.att.Network {
		http.Error(w, "a malformed bundle", http.StatusBadRequest)
		return
	}
	chain, err := manifest.New(b.GetManifests()[0], n.att.fp)
	if err == nil {
		for _, m := range b.GetManifests()[1:] {
			if err = chain.Append(m); err != nil {
				break
			}
		}
	}
	if err != nil {
		http.Error(w, "the manifest chain is not the chain of the fingerprint: "+err.Error(), http.StatusForbidden)
		return
	}
	if fromNode && !e.readSigned(w, r, n, chain, body) {
		return
	}
	var signer sign.PublicKey
	for _, nd := range chain.Current().GetNodes() {
		if nd.GetId() == b.GetIssuerNodeId() && relayNode(chain.Current(), nd) {
			signer = sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: nd.GetApiPubkey()}
		}
	}
	if signer.Key == nil || sign.VerifyAll(sign.PurposeEdgeBundle, signed, signer) != nil {
		http.Error(w, "the signature of the bundle", http.StatusForbidden)
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if n.bundle != nil && b.GetRevision() < n.bundle.GetRevision() {
		http.Error(w, "an older bundle", http.StatusConflict)
		return
	}
	// A newer manifest chain only: a node of an old manifest can not go back.
	if n.chain != nil && chain.Current().GetVersion() < n.chain.Current().GetVersion() {
		http.Error(w, "an older manifest", http.StatusConflict)
		return
	}
	if n.bundle != nil && !fromNode && b.GetRevision() == n.bundle.GetRevision() {
		w.WriteHeader(http.StatusNoContent) // the same bundle again from a peer
		return
	}
	n.bundle, n.signed, n.chain = b, signed, chain
	w.WriteHeader(http.StatusNoContent)
	if fromNode {
		e.shareBundle(n, body)
	}
}

// poll gives the waiting requests that no node holds, with a lease (a long poll of at most maxPoll).
func (e *Edge) poll(w http.ResponseWriter, r *http.Request) {
	n := e.network(r.PathValue("host"), r.PathValue("network"))
	if n == nil {
		http.NotFound(w, r)
		return
	}
	body, err := readBody(r, 1024)
	if err != nil {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	e.mu.Lock()
	chain := n.chain
	e.mu.Unlock()
	node, ok := e.readSignedBy(w, r, n, chain, body)
	if !ok {
		return
	}
	deadline := time.NewTimer(maxPoll)
	defer deadline.Stop()
	e.mu.Lock()
	n.polls++
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		n.polls--
		e.mu.Unlock()
	}()
	for {
		e.mu.Lock()
		now := e.now()
		resp := &edgev1.PollResponse{}
		size := 0
		for _, id := range n.order {
			p := n.waiting[id]
			if p != nil && p.origin != "" && now.After(p.until) {
				delete(n.waiting, id) // the lease of a peer request ended at its replica
				continue
			}
			if p != nil && now.After(p.leased) {
				sz := proto.Size(p.req)
				if len(resp.Requests) > 0 && size+sz > maxPollAnswer {
					continue // S-267: the next poll takes it
				}
				size += sz
				p.leased, p.holder, p.peer = now.Add(requestLease), node, ""
				resp.Requests = append(resp.Requests, p.req)
			}
		}
		wake := n.wake
		e.mu.Unlock()
		if len(resp.Requests) > 0 {
			writeProto(w, resp)
			return
		}
		select {
		case <-wake:
		case <-time.After(requestLease):
		case <-deadline.C:
			writeProto(w, resp)
			return
		case <-r.Context().Done():
			return
		}
	}
}

func writeProto(w http.ResponseWriter, m proto.Message) {
	b, err := proto.Marshal(m)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", protoType)
	_, _ = w.Write(b)
}

// answer gives the answer of a node to the client; the first answer wins.
func (e *Edge) answer(w http.ResponseWriter, r *http.Request) {
	n := e.network(r.PathValue("host"), r.PathValue("network"))
	if n == nil {
		http.NotFound(w, r)
		return
	}
	body, err := readBody(r, e.cfg.Limits.Body*2)
	if err != nil {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	e.mu.Lock()
	chain := n.chain
	e.mu.Unlock()
	node, ok := e.readSignedBy(w, r, n, chain, body)
	if !ok {
		return
	}
	a := &edgev1.RelayAnswer{}
	if proto.Unmarshal(body, a) != nil {
		http.Error(w, "a malformed answer", http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	p := n.waiting[r.PathValue("id")]
	// S-06: only the node of the lease answers (the last poll gave it the request).
	other := p != nil && p.holder != node
	if p != nil && !other {
		delete(n.waiting, r.PathValue("id"))
	}
	e.mu.Unlock()
	if p == nil {
		http.NotFound(w, r)
		return
	}
	if other {
		e.log.Warn("an answer of a node without the lease of the request", "network", n.att.Network)
		http.Error(w, "this node does not hold the request", http.StatusForbidden)
		return
	}
	if p.origin != "" { // ADR-0064: a request of a peer: the answer goes to the replica of the request
		if err := e.forwardAnswer(n, p, a); err != nil {
			e.log.Warn("edge: the answer to the replica of the request", "error", err)
			http.Error(w, "the replica of the request did not take the answer", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	p.answer <- a
	w.WriteHeader(http.StatusNoContent)
}

// relay holds a request of a client until a node answers (at most AnswerWait).
func (e *Edge) relay(w http.ResponseWriter, r *http.Request, n *network, kind string) {
	e.relayWith(w, r, n, kind, nil)
}

// relayWith is relay with the SHA-256 of the bearer token of a SCIM request (S-06: the token does not cross the
// relay).
func (e *Edge) relayWith(w http.ResponseWriter, r *http.Request, n *network, kind string, bearerHash []byte) {
	if len(r.URL.Path)+len(r.URL.RawQuery) > maxRelayURL { // S-267: before the request gets a place
		http.Error(w, "the path and the query are too long", http.StatusRequestURITooLong)
		return
	}
	body, err := readBody(r, e.cfg.Limits.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	var idb [12]byte
	_, _ = rand.Read(idb[:])
	id := base64.RawURLEncoding.EncodeToString(idb[:])
	if e.peers != nil {
		id = e.peers.id + "." + id // the replica of the request
	}
	p := &pending{answer: make(chan *edgev1.RelayAnswer, 1), req: &edgev1.RelayRequest{
		Id: id, Kind: kind, Method: r.Method, Path: r.URL.Path,
		Query: r.URL.RawQuery, ContentType: r.Header.Get("Content-Type"), Body: body,
		ClientAddr: e.clientAddr(r).String(), ReceivedMs: e.now().UnixMilli(), BearerHash: bearerHash}}
	e.mu.Lock()
	if n.chain == nil || !e.place(n, kind) {
		e.mu.Unlock()
		http.Error(w, "the network can not take the request now", http.StatusServiceUnavailable)
		return
	}
	n.waiting[p.req.Id] = p
	n.order = append(n.order, p.req.Id)
	close(n.wake)
	n.wake = make(chan struct{})
	polls := n.polls
	e.mu.Unlock()
	// ADR-0064: no poll of a node waits here: the peers (again after a lease that ended without an answer).
	var again <-chan time.Time
	if e.peers != nil {
		if polls == 0 {
			e.notify(n, p.req.Id)
		}
		t := time.NewTicker(requestLease)
		defer t.Stop()
		again = t.C
	}
	defer func() {
		e.mu.Lock()
		delete(n.waiting, p.req.Id)
		kept := n.order[:0]
		for _, id := range n.order {
			if n.waiting[id] != nil {
				kept = append(kept, id)
			}
		}
		n.order = kept
		e.mu.Unlock()
	}()
	timeout := time.After(e.cfg.Limits.AnswerWait)
	for {
		select {
		case a := <-p.answer:
			writeAnswer(w, r, a)
			return
		case <-timeout:
			http.Error(w, "no server node of the network answered", http.StatusServiceUnavailable)
			return
		case <-r.Context().Done():
			return
		case <-again:
			e.mu.Lock()
			open, polls := e.now().After(p.leased), n.polls
			e.mu.Unlock()
			if open && polls == 0 {
				e.notify(n, p.req.Id)
			}
		}
	}
}

// statusWriter records the status of an answer.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) { w.code = code; w.ResponseWriter.WriteHeader(code) }

// Flush passes a flush on (the long-poll).
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// relayFailed counts a failed relay call of the address in the rate limit; when the limit is reached, the address is
// blocked for the wait (S-29).
func (e *Edge) relayFailed(key string) {
	now := e.now()
	if wait := e.limit.Allow(key, now); wait > 0 {
		e.mu.Lock()
		if len(e.blocked) >= maxBlocked { // a bound of the memory: forget the old entries
			for k, t := range e.blocked {
				if !t.After(now) {
					delete(e.blocked, k)
				}
			}
			if len(e.blocked) >= maxBlocked {
				clear(e.blocked)
			}
		}
		e.blocked[key] = now.Add(wait)
		e.mu.Unlock()
	}
}

// relayBlocked returns the rest of the block of the address (0: not blocked).
func (e *Edge) relayBlocked(key string) time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.blocked[key]
	if !ok {
		return 0
	}
	if d := t.Sub(e.now()); d > 0 {
		return d
	}
	delete(e.blocked, key)
	return 0
}

// maxBlocked is the most blocked addresses of the relay API in memory.
const maxBlocked = 10000

// place reports whether a request of the kind gets a place in the queue of n (e.mu held). S-14 and S-30: the
// requests without authentication at the edge (the callbacks of the OIDC redirect, the back-channel logouts) can not
// use the last quarter of the places: they are for SCIM (a suppressed deactivation is a security effect).
//
// S-53 (SR-2026-12-02b): only the requests of this replica count; the requests of peers (leases, ADR-0064) have
// their own limit (peerPlace).
func (e *Edge) place(n *network, kind string) bool {
	own, open := 0, 0
	for _, p := range n.waiting {
		if p.origin != "" {
			continue
		}
		own++
		if p.req.GetKind() != "scim" {
			open++
		}
	}
	if own >= e.cfg.Limits.Waiting {
		return false
	}
	// S-30 (SR-2026-12-02): the back-channel logouts have no authentication at the edge either: they share the open
	// places with the callbacks; only SCIM (its token) has the reserved quarter.
	if kind == "scim" {
		return true
	}
	return open < e.cfg.Limits.Waiting-max(1, e.cfg.Limits.Waiting/4)
}

// peerPlace reports whether a request of a peer gets a place here (e.mu held): at most Limits.Waiting of them (S-53).
func (e *Edge) peerPlace(n *network) bool {
	peers := 0
	for _, p := range n.waiting {
		if p.origin != "" {
			peers++
		}
	}
	return peers < e.cfg.Limits.Waiting
}

// writeAnswer sends the answer of a node: only some content types, a redirect only to HTTPS.
func writeAnswer(w http.ResponseWriter, r *http.Request, a *edgev1.RelayAnswer) {
	if loc := a.GetLocation(); loc != "" {
		if !strings.HasPrefix(loc, "https://") {
			http.Error(w, "the node answered a redirect that is not HTTPS", http.StatusBadGateway)
			return
		}
		http.Redirect(w, r, loc, http.StatusSeeOther)
		return
	}
	switch ct := a.GetContentType(); ct {
	case "text/plain", "application/json", "application/scim+json":
		w.Header().Set("Content-Type", ct+"; charset=utf-8")
	case "text/html":
		// The pages of a node: no scripts (the CSP of the edge).
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	status := int(a.GetStatus())
	if status < 200 || status > 599 {
		status = http.StatusBadGateway
	}
	w.WriteHeader(status)
	_, _ = w.Write(a.GetBody())
}

// ---- The public endpoints

// clientAddr is the address of the client: the forwarded header only from a trusted proxy.
func (e *Edge) clientAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	addr := ap.Addr().Unmap()
	for _, p := range e.cfg.Proxy.nets {
		if p.Contains(addr) {
			if f := r.Header.Get("X-Forwarded-For"); f != "" {
				parts := strings.Split(f, ",")
				if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
					return a.Unmap()
				}
			}
		}
	}
	return addr
}

// PublicHandler serves the public endpoints of the hosts (plan 32 §4.1).
func (e *Edge) PublicHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" && r.Method == http.MethodGet { // the readiness probe (any Host)
			e.readyz(w)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if r.TLS != nil { // S-15: the edge serves TLS (in the mode proxy, the proxy sets it)
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		host = strings.ToLower(host)
		var hc *HostConfig
		for i := range e.cfg.Hosts {
			if e.cfg.Hosts[i].Name == host {
				hc = &e.cfg.Hosts[i]
			}
		}
		// The TLS server name is the Host header (plan 32 §4.4); an unknown host: 404 as an unknown network.
		if hc == nil || (r.TLS != nil && !strings.EqualFold(r.TLS.ServerName, host)) {
			http.NotFound(w, r)
			return
		}
		if wait := e.limit.Allow(ratelimit.SourceKey(e.clientAddr(r)), e.now()); wait > 0 {
			h.Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		path := r.URL.Path
		switch path {
		case "/.well-known/magrathea":
			e.discovery(w, host, "")
			return
		case "/.well-known/assetlinks.json":
			e.assetlinks(w, host)
			return
		}
		if hc.Prefix != "" {
			rest, ok := strings.CutPrefix(path, hc.Prefix)
			if !ok {
				http.NotFound(w, r)
				return
			}
			path = rest
		}
		if path == "/j" {
			landing(w, "", "") // the token is in the fragment: the edge does not know it, and shows no QR code
			return
		}
		// SCIM 2.0 (release 0.23, plan 32 §13.1): all paths below the base, all methods, only with a known token.
		if name, ok := matchNetworkBase(e.cfg.Paths.Scim, path); ok {
			if n := e.network(host, name); n != nil {
				e.scim(w, r, n)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		for _, rt := range []struct{ pattern, kind, method string }{
			{e.cfg.Paths.OidcCallback, "oidc-callback", http.MethodGet},
			{e.cfg.Paths.BackchannelLogout, "backchannel-logout", http.MethodPost},
			{"/n/{network}/.well-known/magrathea", "discovery", http.MethodGet},
			{"/n/{network}/j", "landing", http.MethodGet},
		} {
			name, ok := matchNetwork(rt.pattern, path)
			if !ok {
				continue
			}
			n := e.network(host, name)
			if n == nil || r.Method != rt.method {
				http.NotFound(w, r)
				return
			}
			switch rt.kind {
			case "discovery":
				e.discovery(w, host, name)
			case "landing":
				// Plan 40 §3.5: the QR code of this page, for the phone (an invitation without a token).
				landing(w, name, "https://"+host+hc.Prefix+"/n/"+name+"/j")
			default:
				e.relay(w, r, n, rt.kind)
			}
			return
		}
		http.NotFound(w, r)
	})
}

// matchNetworkBase matches a path with a base pattern with {network}: the base itself or a path below it.
func matchNetworkBase(pattern, path string) (string, bool) {
	before, after, _ := strings.Cut(pattern, "{network}")
	rest, ok := strings.CutPrefix(path, before)
	if !ok {
		return "", false
	}
	name, tail, _ := strings.Cut(rest, "/")
	if !networkRE.MatchString(name) || ("/"+tail != after && !strings.HasPrefix("/"+tail, after+"/")) {
		return "", false
	}
	return name, true
}

// scim relays a SCIM request when the hash of its bearer token is in the bundle (the pre-filter; the node checks the
// token again). Without a known token: HTTP 401 without a relay.
func (e *Edge) scim(w http.ResponseWriter, r *http.Request, n *network) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	sum := sha256.Sum256([]byte(token))
	known := false
	e.mu.Lock()
	if n.bundle != nil {
		for _, h := range n.bundle.GetScimTokenHashes() {
			known = known || subtle.ConstantTimeCompare(h, sum[:]) == 1
		}
	}
	e.mu.Unlock()
	if !ok || token == "" || !known {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		w.Header().Set("Content-Type", "application/scim+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"401"}`))
		return
	}
	e.relayWith(w, r, n, "scim", sum[:])
}

// matchNetwork matches a path with a pattern with {network}.
func matchNetwork(pattern, path string) (string, bool) {
	before, after, _ := strings.Cut(pattern, "{network}")
	rest, ok := strings.CutPrefix(path, before)
	if !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, after)
	if !ok || !networkRE.MatchString(name) {
		return "", false
	}
	return name, true
}

// DiscoveryEntry is one network of the discovery document (plan 32 §5.1). The descriptor and the manifests are
// signed by the network: the outer document has no signature.
type DiscoveryEntry struct {
	Network       string   `json:"network"`
	Display       string   `json:"display,omitempty"`
	Descriptor    string   `json:"descriptor"`
	ManifestChain []string `json:"manifest_chain"`
	Methods       []string `json:"methods"`
	Edge          string   `json:"edge"`
}

// Discovery is the document /.well-known/magrathea.
type Discovery struct {
	V        int              `json:"v"`
	Kind     string           `json:"kind"`
	Domain   string           `json:"domain"`
	Networks []DiscoveryEntry `json:"networks"`
}

func (e *Edge) discovery(w http.ResponseWriter, host, only string) {
	doc := Discovery{V: 2, Kind: "discovery", Domain: host, Networks: []DiscoveryEntry{}}
	e.mu.Lock()
	for _, a := range e.cfg.Networks {
		n := e.nets[a.Host+"/"+a.Network]
		if a.Host != host || n.bundle == nil || (only == "" && !a.Listed) || (only != "" && a.Network != only) {
			continue
		}
		prefix := ""
		for _, hc := range e.cfg.Hosts {
			if hc.Name == host {
				prefix = hc.Prefix
			}
		}
		en := DiscoveryEntry{Network: a.Network, Display: n.bundle.GetDisplay(), Descriptor: n.bundle.GetJoinDescriptor(),
			Methods: n.bundle.GetMethods(), Edge: "https://" + host + prefix + "/n/" + a.Network}
		for _, m := range n.bundle.GetManifests() {
			b, _ := proto.Marshal(m)
			en.ManifestChain = append(en.ManifestChain, base64.RawURLEncoding.EncodeToString(b))
		}
		doc.Networks = append(doc.Networks, en)
	}
	e.mu.Unlock()
	if only != "" && len(doc.Networks) == 0 {
		http.Error(w, "404 page not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

// assetlinks merges the Digital Asset Links of the networks of the host (release 0.23; "[]" before).
func (e *Edge) assetlinks(w http.ResponseWriter, host string) {
	out := []json.RawMessage{}
	e.mu.Lock()
	for _, a := range e.cfg.Networks {
		n := e.nets[a.Host+"/"+a.Network]
		if a.Host != host || n.bundle == nil || len(n.bundle.GetAssetlinks()) == 0 {
			continue
		}
		var list []json.RawMessage
		if json.Unmarshal(n.bundle.GetAssetlinks(), &list) == nil {
			out = append(out, list...)
		}
	}
	e.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

var landingPage = template.Must(template.New("j").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Magrathea</title></head>
<body style="font-family: sans-serif; max-width: 40em; margin: 2em auto; padding: 0 1em">
<h1>Join a Magrathea network{{if .Network}}: {{.Network}}{{end}}</h1>
{{if .QR}}<p>On a phone: scan this QR code with the Magrathea app (or the camera).</p>
<div style="width: 16em; max-width: 100%">{{.QR}}</div>
<p>On a computer: <code>magrathea join</code> (or <code>sudo magrathea up</code>), and give this address: <code>{{.URL}}</code></p>
{{else}}<p>Open this link in the Magrathea app on this device, or copy the whole link (with the part after #) and use it with
<code>magrathea join</code> on a computer.</p>{{end}}
<p>Compare the network fingerprint with your administrator before you join.</p>
</body></html>
`))

// landing is the static landing page of a join link (ADR-0019): the token stays in the fragment (no script). With
// self (an invitation without a token), the page shows the QR code of its own URL (plan 40 §3.5).
func landing(w http.ResponseWriter, network, self string) {
	data := struct {
		Network, URL string
		QR           template.HTML
	}{Network: network, URL: self}
	if self != "" {
		if svg, err := qrtext.SVG(self); err == nil {
			data.QR = template.HTML(svg) // #nosec: made from the modules, no input in the markup
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = landingPage.Execute(w, data)
}

// readyz answers 200 when the replica can serve the networks (release 0.33, a fix of the edge replicas of ADR-0064):
// without peers at once; with peers when it has a bundle of each attached network (from a node or from a peer; S-85),
// or after two refreshes of the peers (the first replica, or a network that no node publishes). Before that a new replica answers 503, so that
// a load balancer (the readiness probe of the Helm chart) does not send it requests that it can only refuse.
func (e *Edge) readyz(w http.ResponseWriter) {
	ready := e.peers == nil || e.now().Sub(e.started) > 2*peerRefresh
	if !ready { // S-85: a bundle of each attached network
		ready = true
		e.mu.Lock()
		for _, n := range e.nets {
			if n.signed == nil {
				ready = false
				break
			}
		}
		e.mu.Unlock()
	}
	w.Header().Set("Cache-Control", "no-store")
	if !ready {
		http.Error(w, "waiting for the bundles of the networks", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// ---- The listeners

// Handler is the handler of the public listener: the public endpoints, and the relay API when relay_listen is
// empty. S-14: the rate limit of each client address is also before the relay API on this listener.
func (e *Edge) Handler() http.Handler {
	pub := e.PublicHandler()
	if e.cfg.RelayListen != "" {
		return pub
	}
	relay := e.RelayHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, RelayPrefix) {
			// S-29 (SR-2026-12-02): only the calls that fail the check of the signature count; the signed calls of a
			// node (a poll, an answer for each request) are not limited.
			key := ratelimit.SourceKey(e.clientAddr(r))
			if until := e.relayBlocked(key); until > 0 {
				w.Header().Set("Retry-After", fmt.Sprint(int(until.Seconds())+1))
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
			relay.ServeHTTP(sw, r)
			if sw.code == http.StatusUnauthorized || sw.code == http.StatusForbidden {
				e.relayFailed(key)
			}
			return
		}
		pub.ServeHTTP(w, r)
	})
}

// Run serves until ctx ends.
func (e *Edge) Run(ctx context.Context) error {
	public := e.Handler()
	errs := make(chan error, 3)
	var servers []*http.Server
	getCert, protos := e.certificate, []string(nil)
	start := func(addr string, h http.Handler, tlsOn bool) error {
		srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
			WriteTimeout: maxPoll + 10*time.Second, MaxHeaderBytes: 64 << 10}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		if tlsOn {
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: getCert, NextProtos: protos}
			l = tls.NewListener(l, srv.TLSConfig)
		}
		servers = append(servers, srv)
		go func() { errs <- srv.Serve(l) }()
		e.log.Info("edge listening", "address", l.Addr().String(), "tls", tlsOn)
		return nil
	}
	tlsOn := e.cfg.TLS.Mode != "proxy"
	if e.cfg.TLS.Mode == "acme" {
		m, err := e.acmeManager()
		if err != nil {
			return err
		}
		getCert = m.GetCertificate
		protos = []string{"h2", "http/1.1", acme.ALPNProto}
		if a := e.cfg.TLS.ACME.HTTPListen; a != "off" {
			if err := start(a, m.HTTPHandler(nil), false); err != nil {
				return err
			}
		}
	}
	if err := start(e.cfg.Listen, public, tlsOn); err != nil {
		return err
	}
	if e.cfg.RelayListen != "" {
		if err := start(e.cfg.RelayListen, e.RelayHandler(), tlsOn); err != nil {
			return err
		}
	}
	// ADR-0064: the peer listener (TLS with the key of the peers) when the edge has peers.
	if e.peers != nil {
		l, err := net.Listen("tcp", e.peerListen())
		if err != nil {
			return err
		}
		go func() { errs <- e.ServePeers(ctx, l) }()
	}
	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(sctx)
	}
	return nil
}

// certificate gives the certificate of the host of the TLS server name (the mode files); a changed file (its time)
// is read again.
func (e *Edge) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(hello.ServerName)
	for _, h := range e.cfg.Hosts {
		if h.Name != name && (name != "" || len(e.cfg.Hosts) != 1) {
			continue
		}
		ci, err1 := os.Stat(h.CertFile)
		ki, err2 := os.Stat(h.KeyFile)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("edge: the certificate of %s: %v %v", h.Name, err1, err2)
		}
		stamp := ci.ModTime().String() + "/" + ki.ModTime().String()
		e.mu.Lock()
		c, ok := e.certs[h.Name]
		e.mu.Unlock()
		if ok && c.stamp == stamp {
			return c.cert, nil
		}
		kp, err := tls.LoadX509KeyPair(h.CertFile, h.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("edge: the certificate of %s: %w", h.Name, err)
		}
		e.mu.Lock()
		e.certs[h.Name] = cachedCert{stamp: stamp, cert: &kp}
		e.mu.Unlock()
		return &kp, nil
	}
	return nil, fmt.Errorf("edge: no host %q", name)
}

type cachedCert struct {
	stamp string
	cert  *tls.Certificate
}

// acmeManager is the mode acme (plan 32 §8.1): certificates only for the configured hosts; the account key and the
// certificates in the state directory (0700).
func (e *Edge) acmeManager() (*autocert.Manager, error) {
	a := e.cfg.TLS.ACME
	if err := os.MkdirAll(a.StateDir, 0o700); err != nil {
		return nil, err
	}
	var names []string
	for _, h := range e.cfg.Hosts {
		names = append(names, h.Name)
	}
	return &autocert.Manager{Prompt: autocert.AcceptTOS, Cache: autocert.DirCache(a.StateDir),
		HostPolicy: autocert.HostWhitelist(names...), Email: a.Email,
		Client: &acme.Client{DirectoryURL: a.Directory, UserAgent: "magrathea-edge"}}, nil
}
