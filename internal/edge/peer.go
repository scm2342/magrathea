package edge

// More replicas of the edge (ADR-0064, plan 38 §2.6): the replicas share the requests between them, without an
// external queue. A request stays in the replica where its client waits (the replica of the request); when no poll of
// a node waits there, the replica sends a notice to its peers. A peer with a waiting poll takes a lease of the request
// from the replica of the request and gives the request to its node; the answer goes back through the peer. A bundle
// that a node publishes to one replica goes to all peers (each peer checks the signatures itself).
//
// The peers talk only to each other: TLS with a key that all replicas derive from the shared peer key (the client
// pins it), and each call has the peer key (a constant-time compare). A peer is not more trusted than its replica.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// PeerConfig are the peers of the edge (more replicas, ADR-0064). Empty Addresses: one replica, no peers.
type PeerConfig struct {
	// Addresses is a DNS name with the addresses of all replicas (in Kubernetes a headless Service), or a list of
	// host:port separated by commas.
	Addresses string `yaml:"addresses"`
	Port      int    `yaml:"port"`     // the peer port (default 8444)
	Listen    string `yaml:"listen"`   // the peer listener (default :<port>)
	KeyFile   string `yaml:"key_file"` // the shared peer key (32 bytes or more; the same file on all replicas)
}

const (
	defaultPeerPort = 8444
	peerRefresh     = 10 * time.Second
	peerPrefix      = "/peer/v1/"
	peerKeyHeader   = "Magrathea-Peer-Key"
)

// peers is the state of the peers of a replica.
type peers struct {
	id     string // the ID of this replica (random at the start; the prefix of its request IDs)
	key    []byte
	keyMAC []byte // the value of peerKeyHeader (a MAC of the key: the key itself does not cross the network)
	cert   tls.Certificate
	pin    []byte // the public key of the peers (the same on all replicas)
	client *http.Client

	mu    sync.Mutex
	addrs []string // host:port of the other replicas
}

// peerKey derives the TLS key of the peers from the shared peer key.
func peerKeys(shared []byte) (ed25519.PrivateKey, []byte) {
	m := hmac.New(sha256.New, shared)
	m.Write([]byte("magrathea/edge/peer-tls/v1"))
	priv := ed25519.NewKeyFromSeed(m.Sum(nil))
	m = hmac.New(sha256.New, shared)
	m.Write([]byte("magrathea/edge/peer-auth/v1"))
	return priv, m.Sum(nil)
}

func newPeers(cfg PeerConfig) (*peers, error) {
	if cfg.Addresses == "" {
		return nil, nil
	}
	if cfg.KeyFile == "" {
		return nil, errors.New("edge: peers need peers.key_file (the shared key of the replicas)")
	}
	key, err := os.ReadFile(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("edge: the peer key: %w", err)
	}
	key = bytes.TrimSpace(key)
	if len(key) < 32 {
		return nil, errors.New("edge: the peer key has less than 32 bytes")
	}
	priv, mac := peerKeys(key)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "magrathea-edge-peer"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, err
	}
	var idb [6]byte
	_, _ = rand.Read(idb[:])
	p := &peers{id: hex.EncodeToString(idb[:]), key: key, keyMAC: mac,
		cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pin: priv.Public().(ed25519.PublicKey)}
	p.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, // the pin is the check
		VerifyConnection: func(cs tls.ConnectionState) error { // also for a resumed session (S-21)
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate")
			}
			c := cs.PeerCertificates[0]
			if k, ok := c.PublicKey.(ed25519.PublicKey); !ok || !bytes.Equal(k, p.pin) {
				return errors.New("edge: the peer has another key")
			}
			return nil
		}}}}
	return p, nil
}

// refresh resolves the addresses of the other replicas (without the addresses of this host).
func (p *peers) refresh(cfg PeerConfig) {
	port := cfg.Port
	if port == 0 {
		port = defaultPeerPort
	}
	var out []string
	own := ownAddrs()
	if strings.ContainsAny(cfg.Addresses, ",:") {
		for _, a := range strings.Split(cfg.Addresses, ",") {
			if a = strings.TrimSpace(a); a != "" {
				out = append(out, a)
			}
		}
	} else if ips, err := net.LookupHost(cfg.Addresses); err == nil {
		for _, ip := range ips {
			if !own[ip] {
				out = append(out, net.JoinHostPort(ip, strconv.Itoa(port)))
			}
		}
	}
	slices.Sort(out)
	p.mu.Lock()
	p.addrs = out
	p.mu.Unlock()
}

func ownAddrs() map[string]bool {
	out := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			out[ipn.IP.String()] = true
		}
	}
	return out
}

func (p *peers) list() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.addrs)
}

// call sends a peer message (JSON) to the peer at addr and decodes the answer into out (nil: none).
func (p *peers) call(ctx context.Context, addr, what string, in, out any) (int, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+peerPrefix+what, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set(peerKeyHeader, hex.EncodeToString(p.keyMAC))
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return resp.StatusCode, nil
	}
	return resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, maxBundle*2)).Decode(out)
}

// The peer messages.
type peerNotice struct {
	Host, Network, ID string
	Port              int // the peer port of the replica of the request (its address: the source of the call)
}

type peerLease struct {
	Host, Network, ID, Replica string
}

type peerLeased struct {
	Request []byte // edgev1.RelayRequest
}

type peerAnswer struct {
	Host, Network, ID, Replica string
	Answer                     []byte // edgev1.RelayAnswer
}

type peerBundle struct {
	Host, Network string
	Body          []byte // the signed bundle (signv1.Signed)
}

// PeerHandler is the handler of the peer listener.
func (e *Edge) PeerHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+peerPrefix+"notice", e.peerNotice)
	mux.HandleFunc("POST "+peerPrefix+"lease", e.peerLease)
	mux.HandleFunc("POST "+peerPrefix+"answer", e.peerAnswer)
	mux.HandleFunc("POST "+peerPrefix+"bundle", e.peerBundle)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := hex.DecodeString(r.Header.Get(peerKeyHeader))
		if e.peers == nil || err != nil || subtle.ConstantTimeCompare(got, e.peers.keyMAC) != 1 {
			http.Error(w, "not a peer", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBundle*2)).Decode(v); err != nil {
		http.Error(w, "a malformed peer message", http.StatusBadRequest)
		return false
	}
	return true
}

// notify tells the peers that a request waits in this replica.
func (e *Edge) notify(n *network, id string) {
	if e.peers == nil {
		return
	}
	port := e.cfg.Peers.Port
	if port == 0 {
		port = defaultPeerPort
	}
	for _, addr := range e.peers.list() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := e.peers.call(ctx, addr, "notice", peerNotice{Host: n.att.Host, Network: n.att.Network, ID: id,
				Port: port}, nil); err != nil {
				e.log.Debug("peer notice", "peer", addr, "error", err)
			}
		}()
	}
}

// peerNotice: a peer has a waiting request. With a waiting poll of a node here, this replica takes a lease of it.
func (e *Edge) peerNotice(w http.ResponseWriter, r *http.Request) {
	var m peerNotice
	if !readJSON(w, r, &m) {
		return
	}
	w.WriteHeader(http.StatusOK)
	n := e.network(m.Host, m.Network)
	if n == nil {
		return
	}
	e.mu.Lock()
	polls := n.polls
	e.mu.Unlock()
	if polls == 0 {
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return
	}
	origin := net.JoinHostPort(host, strconv.Itoa(m.Port))
	go e.takeLease(n, origin, m.ID)
}

// takeLease asks the replica of the request for a lease and gives the request to the polls here.
func (e *Edge) takeLease(n *network, origin, id string) {
	e.mu.Lock()
	full := !e.peerPlace(n)
	e.mu.Unlock()
	if full {
		return // S-53: no lease that this replica can not keep
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out peerLeased
	code, err := e.peers.call(ctx, origin, "lease", peerLease{Host: n.att.Host, Network: n.att.Network, ID: id,
		Replica: e.peers.id}, &out)
	if err != nil || code != http.StatusOK {
		return // another peer was first, or the request ended
	}
	req := &edgev1.RelayRequest{}
	if proto.Unmarshal(out.Request, req) != nil || req.GetId() != id {
		return
	}
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if n.waiting[id] != nil || !e.peerPlace(n) {
		return
	}
	// A request of a peer: open for the polls here until the lease at the replica of the request ends.
	n.waiting[id] = &pending{req: req, origin: origin, until: now.Add(requestLease)}
	n.order = append(n.order, id)
	close(n.wake)
	n.wake = make(chan struct{})
}

// peerLease gives a waiting request of this replica to a peer (the lease holder is the peer).
func (e *Edge) peerLease(w http.ResponseWriter, r *http.Request) {
	var m peerLease
	if !readJSON(w, r, &m) {
		return
	}
	n := e.network(m.Host, m.Network)
	if n == nil {
		http.NotFound(w, r)
		return
	}
	e.mu.Lock()
	p := n.waiting[m.ID]
	now := e.now()
	ok := p != nil && p.origin == "" && now.After(p.leased)
	if ok {
		p.leased, p.holder, p.peer = now.Add(requestLease), sign.KeyID{}, m.Replica
	}
	e.mu.Unlock()
	if !ok {
		http.Error(w, "the request is not open", http.StatusConflict)
		return
	}
	b, err := proto.Marshal(p.req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(peerLeased{Request: b})
}

// peerAnswer is the answer of a node through a peer that holds the lease.
func (e *Edge) peerAnswer(w http.ResponseWriter, r *http.Request) {
	var m peerAnswer
	if !readJSON(w, r, &m) {
		return
	}
	n := e.network(m.Host, m.Network)
	a := &edgev1.RelayAnswer{}
	if n == nil || proto.Unmarshal(m.Answer, a) != nil {
		http.Error(w, "a malformed answer", http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	p := n.waiting[m.ID]
	ok := p != nil && p.origin == "" && p.peer == m.Replica
	if ok {
		delete(n.waiting, m.ID)
	}
	e.mu.Unlock()
	if !ok {
		http.Error(w, "this peer does not hold the request", http.StatusConflict)
		return
	}
	p.answer <- a
	w.WriteHeader(http.StatusOK)
}

// forwardAnswer sends the answer of a node to the replica of the request.
func (e *Edge) forwardAnswer(n *network, p *pending, a *edgev1.RelayAnswer) error {
	b, err := proto.Marshal(a)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code, err := e.peers.call(ctx, p.origin, "answer", peerAnswer{Host: n.att.Host, Network: n.att.Network,
		ID: p.req.GetId(), Replica: e.peers.id, Answer: b}, nil)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("the replica of the request: HTTP %d", code)
	}
	return err
}

// shareBundle gives a bundle to the peers (each checks its signature and its chain).
func (e *Edge) shareBundle(n *network, body []byte) {
	if e.peers == nil {
		return
	}
	m := peerBundle{Host: n.att.Host, Network: n.att.Network, Body: body}
	for _, addr := range e.peers.list() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := e.peers.call(ctx, addr, "bundle", m, nil); err != nil {
				e.log.Debug("peer bundle", "peer", addr, "error", err)
			}
		}()
	}
}

// peerBundle is the bundle of a node through a peer: the same checks as a PUT of the node.
func (e *Edge) peerBundle(w http.ResponseWriter, r *http.Request) {
	var m peerBundle
	if !readJSON(w, r, &m) {
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPut, RelayPrefix+m.Host+"/"+m.Network+"/bundle",
		bytes.NewReader(m.Body))
	if err != nil {
		http.Error(w, "a malformed bundle", http.StatusBadRequest)
		return
	}
	req.SetPathValue("host", m.Host)
	req.SetPathValue("network", m.Network)
	rec := &statusWriter{ResponseWriter: w}
	e.storeBundle(rec, req, false)
}

// ServePeers serves the peers on the listener l (TLS with the key of the peers) and refreshes their addresses each
// 10 s, until ctx ends. Without peers it does nothing.
func (e *Edge) ServePeers(ctx context.Context, l net.Listener) error {
	if e.peers == nil {
		return nil
	}
	e.peers.refresh(e.cfg.Peers)
	go func() {
		t := time.NewTicker(peerRefresh)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				e.peers.refresh(e.cfg.Peers)
				e.resync()
			}
		}
	}()
	srv := &http.Server{Handler: e.PeerHandler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	e.log.Info("edge peers", "address", l.Addr().String(), "replica", e.peers.id)
	err := srv.Serve(tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{e.peers.cert}}))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// peerListen is the address of the peer listener.
func (e *Edge) peerListen() string {
	if e.cfg.Peers.Listen != "" {
		return e.cfg.Peers.Listen
	}
	port := e.cfg.Peers.Port
	if port == 0 {
		port = defaultPeerPort
	}
	return ":" + strconv.Itoa(port)
}

// resync sends the current bundles to the peers (a replica that started later, or missed a bundle, gets it; the
// peers ignore a bundle that is not newer).
func (e *Edge) resync() {
	e.mu.Lock()
	var out []struct {
		n    *network
		body []byte
	}
	for _, n := range e.nets {
		if n.signed != nil {
			if b, err := proto.Marshal(n.signed); err == nil {
				out = append(out, struct {
					n    *network
					body []byte
				}{n, b})
			}
		}
	}
	e.mu.Unlock()
	for _, x := range out {
		e.shareBundle(x.n, x.body)
	}
}
