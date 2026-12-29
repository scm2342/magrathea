package k8sproxy

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

// Keys are the device keys of a proxy: the Nebula key (X25519) and the signing key (Ed25519).
type Keys struct {
	Nebula  []byte             // the private X25519 key
	Signing ed25519.PrivateKey // the device key (plans/16)
	// State is the last answer of the enrollment with the current certificate (a K8SServiceEnrollProxyResponse;
	// keys: secret): a restart starts Nebula with it, without a server node (plan 56 §9.3).
	State []byte
}

// NewKeys makes new device keys.
func NewKeys() (*Keys, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Keys{Nebula: k.Bytes(), Signing: priv}, nil
}

// NebulaPublic returns the public Nebula key.
func (k *Keys) NebulaPublic() ([]byte, error) {
	p, err := ecdh.X25519().NewPrivateKey(k.Nebula)
	if err != nil {
		return nil, err
	}
	return p.PublicKey().Bytes(), nil
}

// KeyStore keeps the keys and the state of a proxy (keys: secret, plan 56 §9.3): a Secret of the proxy. Load returns
// nil without keys.
type KeyStore interface {
	Load(ctx context.Context) (*Keys, error)
	Save(ctx context.Context, k *Keys) error
}

// Proxy is the device of one publication.
type Proxy struct {
	cfg     *Config
	log     *slog.Logger
	version string
	store   KeyStore // nil: keys: memory
	now     func() time.Time
	// fwd connects the ports to the backend, with the limits of S-339 (the defaults).
	fwd *overlayproxy.Forwarder
	// fetch asks another node for the configuration (the agreement, S-334); nil: fetchBundle.
	fetch func(ctx context.Context, t target) (*apiv1.ConfigBundle, error)

	fp   []byte
	pins [][]byte

	mu     sync.Mutex
	keys   *Keys
	signer sign.Signer
	device string
	cert   []byte // the operational certificate (PEM)
	chain  *manifest.Chain
	bundle *apiv1.ConfigBundle
	last   *apiv1.K8SServiceEnrollProxyResponse // the last enrollment with the current certificate
	nebula *overlayproxy.Nebula
	// statement is the statement ServiceIdKey of the signing key for the current certificate (a serialized Signed;
	// plan 66 §5); nil: none. statementTo is its end when a node of the newest manifest signed it for the own keys
	// (checkStatement); zero: not valid. statementAt is the time of the last renewal for a statement.
	statement                []byte
	statementTo, statementAt time.Time
	// statementNow: renew for a statement at the next check, before statementRetry (S-521: a new manifest made the
	// statement invalid, or the identity turned on). manifestsWanted: ask for the manifests before manifestCheck
	// (a long-poll answer named a newer version, or a statement of an unknown node key came).
	statementNow, manifestsWanted bool
	// statementKept: the statement is of an older certificate, because a renewal came without one (S-532).
	statementKept bool
	// wake starts the next check of the loop of Run at once (S-521).
	wake chan struct{}
	// refetch: a start from state.pb, whose table has no rows (plan 66 §4): ask for the configuration again.
	refetch bool
	// peerCert replaces the certificate of the tunnel of a caller (tests); nil: Nebula.
	peerCert func(netip.Addr) *callertable.PeerCert
}

// New returns a proxy. store is nil for keys: memory.
func New(cfg *Config, store KeyStore, version string, log *slog.Logger) (*Proxy, error) {
	fp, err := cfg.fingerprint()
	if err != nil {
		return nil, err
	}
	pins, err := cfg.pins()
	if err != nil {
		return nil, err
	}
	if cfg.Keys == "secret" && store == nil {
		return nil, errors.New("k8s proxy: keys secret without a store")
	}
	p := &Proxy{cfg: cfg, log: log, version: version, store: store, now: time.Now, fp: fp, pins: pins,
		wake: make(chan struct{}, 1)}
	p.fwd = p.forwarder()
	return p, nil
}

// token reads the projected ServiceAccount token (the kubelet renews the file).
func (p *Proxy) token() (string, error) {
	b, err := os.ReadFile(p.cfg.TokenFile)
	if err != nil {
		return "", fmt.Errorf("the ServiceAccount token: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// target is an API endpoint and its server node (empty: not known; only for calls without a signed request).
type target struct{ url, node string }

// targets returns the API endpoints: those of the configuration, then those of the manifest with their nodes. signed:
// only targets with a node (a signed request names the node); without endpoints in the manifest, each endpoint of the
// configuration with each node of the manifest.
func (p *Proxy) targets(signed bool) []target {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []target
	if !signed {
		for _, e := range p.cfg.Network.Endpoints {
			out = append(out, target{url: e})
		}
	}
	if p.chain == nil {
		return out
	}
	nodes := p.chain.Current().GetNodes()
	for _, n := range nodes {
		for _, e := range n.GetApiEndpoints() {
			out = append(out, target{url: e, node: n.GetId()})
		}
	}
	if signed && len(out) == 0 {
		for _, e := range p.cfg.Network.Endpoints {
			for _, n := range nodes {
				out = append(out, target{url: e, node: n.GetId()})
			}
		}
	}
	return out
}

// allPins returns the TLS pins: those of the verified manifest, or those of the configuration before the first
// enrollment (S-338: the pin of a removed node goes with the manifest).
func (p *Proxy) allPins() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out [][]byte
	if p.chain != nil {
		for _, n := range p.chain.Current().GetNodes() {
			if h := n.GetTlsSpkiHash(); len(h) > 0 {
				out = append(out, h)
			}
		}
	}
	if len(out) == 0 {
		out = slices.Clone(p.pins)
	}
	return out
}

// enroll calls EnrollProxy on the server nodes in turn, with the keys and a fresh token. It verifies the manifest
// chain from the network fingerprint.
func (p *Proxy) enroll(ctx context.Context) error {
	tok, err := p.token()
	if err != nil {
		return err
	}
	p.mu.Lock()
	keys := p.keys
	p.mu.Unlock()
	pub, err := keys.NebulaPublic()
	if err != nil {
		return err
	}
	req := &apiv1.K8SServiceEnrollProxyRequest{PublicationId: p.cfg.Publication, Token: tok, NebulaPubkey: pub,
		SigningPubkey: keys.Signing.Public().(ed25519.PublicKey)}
	var errs []error
	for _, t := range p.targets(false) {
		c := apiv1connect.NewK8SServiceClient(apiclient.New(p.allPins(), nil, ""), t.url)
		res, err := c.EnrollProxy(ctx, connect.NewRequest(req))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.url, err))
			// A refused token is the same at each node; the token is good for one call.
			if code := connect.CodeOf(err); code == connect.CodeUnauthenticated || code == connect.CodeNotFound ||
				code == connect.CodeResourceExhausted || code == connect.CodePermissionDenied {
				break
			}
			continue
		}
		return p.accept(res.Msg)
	}
	return fmt.Errorf("k8s proxy: the enrollment: %w", errors.Join(errs...))
}

// accept takes the answer of an enrollment: the manifest chain (verified from the fingerprint), the certificate (for
// the own key, the name and the networks of the device) and the configuration.
func (p *Proxy) accept(res *apiv1.K8SServiceEnrollProxyResponse) error {
	ms := res.GetManifests()
	if len(ms) == 0 {
		return errors.New("k8s proxy: the answer has no manifest chain")
	}
	chain, err := manifest.New(ms[0], p.fp)
	if err != nil {
		return fmt.Errorf("k8s proxy: the manifest chain: %w", err)
	}
	for _, m := range ms[1:] {
		if err := chain.Append(m); err != nil {
			return fmt.Errorf("k8s proxy: the manifest chain: %w", err)
		}
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(res.GetOperationalCert())
	if err != nil {
		return fmt.Errorf("k8s proxy: the certificate: %w", err)
	}
	p.mu.Lock()
	pub, err := p.keys.NebulaPublic()
	p.mu.Unlock()
	if err != nil {
		return err
	}
	if string(c.PublicKey()) != string(pub) {
		return errors.New("k8s proxy: the certificate is not for the key of the proxy")
	}
	if res.GetConfig() == nil {
		return errors.New("k8s proxy: the answer has no configuration")
	}
	p.mu.Lock()
	p.device, p.cert, p.chain, p.bundle, p.last = res.GetDeviceId(), res.GetOperationalCert(), chain, res.GetConfig(), res
	p.takeStatement(res.GetServiceidKey())
	p.mu.Unlock()
	p.log.Info("enrolled", "device", res.GetDeviceId(), "name", c.Name(), "queued", res.GetQueued(),
		"not_after", c.NotAfter())
	return nil
}

// renewalFraction: the proxy renews its certificate after this part of its lifetime (as the agent, plans/18).
const renewalFraction = 0.25

// renew gets a new certificate: Renew with the device key (no token, no limit of the enrollments), else a new
// enrollment with a fresh token.
func (p *Proxy) renew(ctx context.Context) error {
	p.mu.Lock()
	signer := p.signer
	p.mu.Unlock()
	for _, t := range p.targets(true) {
		c := apiv1connect.NewAgentServiceClient(apiclient.New(p.allPins(), signer, t.node), t.url)
		res, err := c.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
		if err != nil {
			p.log.Info("renewal", "endpoint", t.url, "error", err)
			continue
		}
		if crt := res.Msg.GetCerts().GetOperationalCert(); len(crt) > 0 {
			if err := p.checkRenewed(crt); err != nil {
				p.log.Warn("renewal: a false certificate", "endpoint", t.url, "error", err)
				continue
			}
			p.renewed(crt, res.Msg.GetServiceidKey())
			return nil
		}
	}
	return p.enroll(ctx)
}

// checkRenewed checks a renewed certificate (S-622): it is for the key of the proxy, a CA of the manifest chain signed
// it, and it is valid now. A false answer is an error of that node: the proxy asks the next node.
func (p *Proxy) checkRenewed(crt []byte) error {
	p.mu.Lock()
	keys, chain := p.keys, p.chain
	p.mu.Unlock()
	if keys == nil || chain == nil {
		return errors.New("no keys or no manifest chain")
	}
	pub, err := keys.NebulaPublic()
	if err != nil {
		return err
	}
	return pki.CheckIssued(crt, pub, chain.CABundlePEM(), p.now())
}

// renewed takes the certificate and the statement (nil: none) of a renewal. A renewal without a statement keeps the
// old statement while it is valid (S-532): it is for the same keys, and the backends accept it until its end; the
// proxy tries again for a new one (statementDue).
func (p *Proxy) renewed(crt []byte, st *signv1.Signed) {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	keep := st == nil && len(p.statement) > 0 && now.Before(p.statementTo)
	p.cert = crt
	if p.last != nil {
		p.last = proto.CloneOf(p.last)
		p.last.OperationalCert = crt
		if !keep {
			p.last.ServiceidKey = st
		}
	}
	if keep {
		p.statementKept = true
		return
	}
	p.takeStatement(st)
}

// renewalDue reports whether the certificate should be renewed at now.
func (p *Proxy) renewalDue(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, _, err := cert.UnmarshalCertificateFromPEM(p.cert)
	return err != nil || pki.RenewalDue(c, now, renewalFraction)
}

// certValid reports whether the certificate is valid at now.
func (p *Proxy) certValid(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, _, err := cert.UnmarshalCertificateFromPEM(p.cert)
	return err == nil && now.After(c.NotBefore()) && now.Before(c.NotAfter())
}

// loadKeys gets the keys: from the store (keys: secret) or new ones (keys: memory, or an empty store).
func (p *Proxy) loadKeys(ctx context.Context) error {
	var k *Keys
	if p.store != nil {
		var err error
		if k, err = p.store.Load(ctx); err != nil {
			return fmt.Errorf("k8s proxy: the keys: %w", err)
		}
	}
	if k == nil {
		var err error
		if k, err = NewKeys(); err != nil {
			return err
		}
		if p.store != nil {
			if err := p.store.Save(ctx, k); err != nil {
				return fmt.Errorf("k8s proxy: the keys: %w", err)
			}
		}
	}
	p.mu.Lock()
	p.keys, p.signer = k, sign.NewEd25519Signer(k.Signing)
	p.mu.Unlock()
	return nil
}

// persist writes the keys and the last enrollment into the store (keys: secret). An error is only logged: the proxy
// operates, and the next restart enrolls again.
func (p *Proxy) persist(ctx context.Context) {
	if p.store == nil {
		return
	}
	p.mu.Lock()
	k, last := *p.keys, p.last
	p.mu.Unlock()
	if last == nil {
		return
	}
	b, err := proto.Marshal(withoutRows(last)) // plan 66 §4: not the rows of the table
	if err != nil {
		p.log.Error("the state of the proxy", "error", err)
		return
	}
	k.State = b
	if err := p.store.Save(ctx, &k); err != nil {
		p.log.Warn("the state of the proxy is not saved", "error", err)
	}
}

// restore takes the stored enrollment (keys: secret) when its certificate is still valid. It reports whether Nebula
// can start without a server node.
func (p *Proxy) restore() bool {
	p.mu.Lock()
	state := p.keys.State
	p.mu.Unlock()
	if len(state) == 0 {
		return false
	}
	res := &apiv1.K8SServiceEnrollProxyResponse{}
	if err := proto.Unmarshal(state, res); err != nil {
		p.log.Warn("the stored state is not valid: enroll again", "error", err)
		return false
	}
	if err := p.accept(res); err != nil {
		p.log.Warn("the stored state is not valid: enroll again", "error", err)
		return false
	}
	p.mu.Lock()
	p.refetch = true // plan 66 §4: the table of the state has no rows
	p.mu.Unlock()
	return p.certValid(p.now())
}

// Run enrolls, starts Nebula and the ports, and keeps the certificate and the configuration current until ctx ends.
func (p *Proxy) Run(ctx context.Context) error {
	health := &http.Server{Addr: p.cfg.Health, Handler: p.healthHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := health.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.log.Error("health endpoint", "error", err)
		}
	}()
	defer health.Close()
	if err := p.loadKeys(ctx); err != nil {
		return err
	}
	for !p.restore() {
		err := p.enroll(ctx)
		if err == nil {
			p.persist(ctx)
			break
		}
		p.log.Warn("enrollment failed: try again", "error", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(30 * time.Second):
		}
	}
	if err := p.start(); err != nil {
		return err
	}
	defer p.stop()
	go p.watch(ctx)
	reported := p.report(ctx) // plan 66 §4: also after a start from state.pb
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var manifestsAt time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-p.wake: // S-521: a newer manifest, or the identity turned on
		}
		if !reported {
			reported = p.report(ctx)
		}
		if now := p.now(); p.manifestsDue(now, manifestsAt) {
			manifestsAt = now
			p.followManifests(ctx)
		}
		if !p.renewalDue(p.now()) && !p.statementDue(p.now()) {
			continue
		}
		if err := p.renew(ctx); err != nil {
			p.log.Warn("renewal failed", "error", err)
			p.renewalFailed(err)
			continue
		}
		reported = p.report(ctx)
		p.persist(ctx)
		if err := p.reload(); err != nil {
			p.log.Error("reload after the renewal", "error", err)
		}
	}
}

// watch long-polls the configuration of the device and reloads Nebula at a change.
func (p *Proxy) watch(ctx context.Context) {
	for ctx.Err() == nil {
		p.mu.Lock()
		signer, known, refetch := p.signer, p.bundle, p.refetch
		p.mu.Unlock()
		knownHash := known.GetConfigHash()
		if refetch {
			knownHash = nil // plan 66 §4: the node answers at once, also with the same configuration
		}
		var changed *apiv1.ConfigBundle
		pause := 5 * time.Second
		for _, t := range p.targets(true) {
			c := apiv1connect.NewAgentServiceClient(apiclient.New(p.allPins(), signer, t.node), t.url)
			res, err := c.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{KnownVersion: known.GetConfigVersion(),
				KnownHash: knownHash}))
			if err != nil {
				p.log.Info("configuration", "endpoint", t.url, "error", err)
				continue
			}
			p.noteManifestVersion(res.Msg.GetLatestManifestVersion()) // S-521
			wait := 5 * time.Second
			if b := res.Msg.GetConfig(); b != nil && (refetch || string(b.GetConfigHash()) != string(known.GetConfigHash())) {
				// S-334: not an older version, and the agreement of a second node (ADR-0043).
				merged, err := b, p.newer(b)
				if err == nil {
					merged, err = p.agreed(ctx, b, t.node)
				}
				switch {
				case err != nil:
					p.log.Warn("new configuration refused", "node", t.node, "error", err)
					wait = agreeRetry
				case merged == nil:
					p.log.Warn("new configuration not applied: no second node confirms it yet", "node", t.node,
						"config_version", b.GetConfigVersion())
					wait = agreeRetry
				default:
					changed = merged
				}
			}
			if changed == nil {
				pause = wait
			}
			break
		}
		if changed != nil {
			if err := p.applyBundle(changed); err != nil {
				p.log.Error("reload of the configuration", "error", err)
			}
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// healthHandler serves /healthz (the process runs) and /readyz (plan 56 §9.5: a valid certificate and a lighthouse
// that answers).
func (p *Proxy) healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if why := p.notReady(); why != "" {
			http.Error(w, why, http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}

// notReady returns why the proxy is not ready (empty: ready).
func (p *Proxy) notReady() string {
	switch {
	case !p.certValid(p.now()):
		return "no valid certificate"
	}
	p.mu.Lock()
	n := p.nebula
	p.mu.Unlock()
	if n == nil {
		return "nebula does not run"
	}
	if !n.LighthouseUp() {
		return "no lighthouse answers"
	}
	return ""
}
