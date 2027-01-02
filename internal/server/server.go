package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/otelconnect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/identity"
	"github.com/scm2342/magrathea/internal/identity/rules"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/telemetry"
	"github.com/scm2342/magrathea/internal/tlspin"
	"github.com/scm2342/magrathea/internal/tracing"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
)

// maxRequestBody is the largest request body (plans/16: signed bodies up to 16 MiB are possible, but the API of
// Phase 1 needs only small requests).
const maxRequestBody = 1 << 20

// Raft is the write path of the server: internal/raftnode.Node.
type Raft interface {
	Apply(ctx context.Context, entry []byte) (fsm.Result, error)
	Changed() <-chan struct{}
}

// Config configures a server.
type Config struct {
	NodeID  string
	NodeKey ed25519.PrivateKey
	CA      pki.Issuer
	State   *sql.DB // replicated state (store.KindState): reads only
	Local   *sql.DB // node-local data (store.KindLocal): the issue log
	Raft    Raft
	APIPort uint16           // default DefaultAPIPort
	Now     func() time.Time // default time.Now
	// VoteKey is the vote key of the node (ADR-0048); nil: the node key votes.
	VoteKey ed25519.PrivateKey
	// NodeSigner and VoteSigner, when set, sign instead of NodeKey and VoteKey (the keys of internal/signer,
	// ADR-0049); NodeKey then only gives the public key.
	NodeSigner, VoteSigner sign.Signer
	// AttestK8s signs a statement of a Kubernetes ServiceAccount token (signer.Keys.AttestK8s, S-331, S-333); nil:
	// NodeKey signs it (the tests).
	AttestK8s func(*signerv1.AttestK8SRequest) (*signv1.Signed, error)
	// ServiceIDKey signs the statement ServiceIdKey of a proxy (plan 66 §5) without a guard (signer.Keys,
	// SignServiceIDKey); nil: NodeKey signs it (the tests). With a guard, the signer process signs it with the
	// certificate.
	ServiceIDKey func(*signv1.ServiceIdKey) (*signv1.Signed, error)
	// NebulaPub is the Nebula key of this node (X25519): the version report sends it (ADR-0052).
	NebulaPub []byte
	// Guarded: the CA is in the signer process, whose guard checks the entitlements (ADR-0052); a certificate waits
	// for them. Without it (the key files of a lab, the tests), there is no guard and no wait.
	Guarded bool
	// SignerState returns the state of the guard of the signer process (S-08, ADR-0057): empty when it can issue;
	// nil without a signer process.
	SignerState func(context.Context) (string, error)
	// KeyProtection returns how this node keeps the wrapping keys of its keys (plan 57 step i; ADR-0100: the weaker
	// one of the signer and the server process): credential, host, file or none; the version report sends it. nil:
	// not known.
	KeyProtection func(context.Context) (string, error)
	// CAOverlap, when set, is L of the CA rotation (ADR-0047) instead of the largest lifetime: for tests only.
	CAOverlap time.Duration
	Logger    *slog.Logger  // default slog.Default
	MaxWait   time.Duration // longest WatchConfig long-poll, default 55 s

	APIEndpoints []string       // https://host:port of this node, for join descriptors
	NodeCert     *signv1.Signed // NodeCert of the offline root (nil without a root)

	// Fresh returns the last time when the state of this node was confirmed current (plans/08 G3); nil: always now
	// (one node without Raft in the tests).
	Fresh func() time.Time
	// The telemetry of the node for the monitoring API (plans/12): its metrics and its log ring buffer.
	Gatherer prometheus.Gatherer
	Ring     *telemetry.Ring
	Spans    *tracing.SpanRing
	// Recheck checks the freshness now (raftnode.CheckFresh) before a stale node refuses a renewal: after the
	// start, the periodic check has not run yet.
	Recheck func() bool
	// The credential key (plans/07): only credential nodes have it. Without it, the node can not check logins.
	CredentialPub, CredentialPriv *[32]byte

	// OidcPublicOnly: the connections to the IdPs go only to public addresses (S-20, release 0.26).
	OidcPublicOnly bool
	// BackupSpool is the spool folder of the automatic backups of this node (plan 44 §3.6); empty: none.
	BackupSpool string
	// BridgeStatusDir is the runtime folder of the WireGuard bridges of this node (S-430: their state in the metrics);
	// empty: none.
	BridgeStatusDir string

	Limits   *Limits               // rate limits; nil: DefaultLimits
	Registry prometheus.Registerer // metrics (plans/12); nil: a private registry
}

// Server implements EnrollService and AgentService.
type Server struct {
	// idleSeen: the devices whose refused renewal (release 0.28) is in the audit log, and when (once a day; S-565: once
	// for each network access of a short limit); idleSeenMark.
	idleSeen sync.Map
	// confirmMs is the time of the last confirmation by a login (ConfirmDeviceLogin): each command gets a new
	// millisecond, so that two logins in the same millisecond are not the same entry (a replay for the state machine).
	confirmMs atomic.Int64
	// limitScopeHook (tests only, S-559): called with each user whose limits limitsBefore and limitsLonger compute
	// ("": the whole network).
	limitScopeHook func(userID string)
	// idpAuthSeen is the last audit event of an IdP without a fresh authentication (plan 68 §4.3): IdP ID → time.
	idpAuthSeen sync.Map
	cfg         Config
	signer      sign.Signer
	verifier    *sign.RequestVerifier
	bodies      *bodies                         // the budgets of the requests before the authentication (S-589)
	overlayNets atomic.Pointer[[2]netip.Prefix] // InOverlay
	log         *slog.Logger
	// freshness is the source of the newest freshness statement (SetFreshness; nil: none).
	freshness atomic.Pointer[func() *signv1.Signed]
	// credStatement is the source of the newest statement of the credential key (SetCredentialStatement, ADR-0078).
	credStatement atomic.Pointer[func() *signv1.Signed]
	// adminStatement is the source of the statements of the voters about the sessions of the admins (plan 65 §5,
	// question 561; SetAdminSessionStatement).
	adminStatement atomic.Pointer[func(ctx context.Context, deviceID string, startMs int64) *signv1.Signed]
	// attStatement is the source of the newest statement of the attachments (SetAttachmentStatement, plan 60 §3.4).
	attStatement atomic.Pointer[func() (*signv1.Signed, [][]byte)]
	// backup: the source of the backups (SetBackup, ADR-0046; nil: none).
	backup atomic.Pointer[func(ctx context.Context) (*backupv1.Backup, error)]
	// cas: the CAs of this node (SetCAs; nil: only cfg.CA).
	cas atomic.Pointer[caSet]
	// featureStepped is the time of the last freshness statement that DeviceFeatureStep submitted.
	featureStepped atomic.Int64
	// expiryStepped is the time of the last freshness statement that DeviceExpiryStep submitted.
	expiryStepped atomic.Int64
	// consentStepped is the time of the last freshness statement that ConsentStep submitted (plan 47 §4.4).
	consentStepped atomic.Int64
	// pruned is the time of the last freshness statement that PruneAudit submitted.
	pruned atomic.Int64

	enrollMu sync.Mutex // one enrollment at a time: address selection and Raft apply
	reportMu sync.Mutex // one version report at a time: a report with older values must not come after a newer one

	cacheMu sync.Mutex
	cache   *snapshot // compiled configurations at one applied index

	totpMu    sync.Mutex
	totpSteps map[string]uint64 // last accepted TOTP step for each credential, before the replication

	webauthnUsed usedChallenges // the passkey challenges that this node accepted (plans/29)
	oidcUsed     usedChallenges // the OIDC logins that this node completed (plan 32)
	oidcCache    oidcProviders  // the discovery documents and the keys of the IdPs

	refresher        refresherState     // the refresher of the refresh tokens (plan 32 §2.6)
	webhook          webhookState       // the sender of the webhook (plan 41 §2.3)
	identityLimit    identityLimitState // the identities that wait for the limit at the last step of the leader (ADR-0104)
	replicaConfirmed atomic.Int64       // Unix ms: this node submitted an entry, and its replica has it (SignEntitlements)
	backups          backupState        // the automatic backups (plan 44 §3.5)
	edges            edgeRelays         // the relays to the attached edges (plan 32 §4.3)

	rulesMu       sync.Mutex // the last compiled identity rules (plan 32 §7.4)
	rulesText     string
	rulesCompiled *rules.Compiled
	rulesParsed   *identity.Rules
	previews      chan struct{} // the places of the parallel previews (F01)

	limits  *limiters
	polls   polls       // the WatchConfig long-polls of each device (S-04)
	paths   pathBuffer  // the live paths (release 0.25, plan 34)
	reports reportState // the reports of the devices (release 0.53, plan 65 §3.6)
	metrics *metrics
	logKick chan struct{} // a new entry in a local log (issue log, audit log)

	credMu sync.RWMutex // the credential key: from the configuration, or later from a share (plans/23)

	k8s        k8sState             // the used tokens and the key reports of the Kubernetes clusters (plan 56)
	over       overlay              // the state with the queued enrollments (question 100)
	tracer     trace.Tracer         // spans of the node (plans/12); nil: none
	tp         trace.TracerProvider // for the interceptor of the API
	overCache  *snapshot            // the configurations of the overlay
	cacheLocal string               // the local revocations of the cached snapshot
	held       *heldSet             // the configurations from before a staged rollout (plans/08 G7)
}

// New returns a server.
func New(cfg Config) (*Server, error) {
	if cfg.NodeSigner == nil && cfg.NodeKey != nil {
		cfg.NodeSigner = signer.NodeSigner(cfg.NodeKey)
	}
	if cfg.VoteSigner == nil && cfg.VoteKey != nil {
		cfg.VoteSigner = signer.VoteSigner(cfg.VoteKey)
	}
	if cfg.NodeID == "" || cfg.NodeSigner == nil || cfg.CA == nil || cfg.State == nil || cfg.Local == nil || cfg.Raft == nil {
		return nil, errors.New("server: incomplete configuration")
	}
	if cfg.APIPort == 0 {
		cfg.APIPort = DefaultAPIPort
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MaxWait == 0 {
		cfg.MaxWait = 55 * time.Second
	}
	v, err := sign.NewRequestVerifier(sign.RequestVerifierConfig{Node: cfg.NodeID, Now: cfg.Now})
	if err != nil {
		return nil, err
	}
	limits := DefaultLimits()
	if cfg.Limits != nil {
		limits = *cfg.Limits
	}
	s := &Server{cfg: cfg, signer: cfg.NodeSigner, verifier: v, bodies: newBodies(), log: cfg.Logger,
		totpSteps: map[string]uint64{}, limits: newLimiters(limits), logKick: make(chan struct{}, 1),
		previews: make(chan struct{}, maxPreviews)}
	reg := cfg.Registry
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	s.metrics = newMetrics(reg, s)
	return s, nil
}

// TLSConfig returns the TLS server configuration: a self-signed certificate of the node key (plans/16).
func (s *Server) TLSConfig() (*tls.Config, error) {
	cert, _, err := tlspin.Certificate(s.cfg.NodeKey, s.cfg.NodeID, s.cfg.Now())
	if err != nil {
		return nil, err
	}
	return tlspin.ServerConfig(cert), nil
}

// StateDB returns the replicated state database (read only for the caller; the cluster peers, plans/23).
func (s *Server) StateDB() *sql.DB { return s.cfg.State }

// Handler returns the HTTP handler of the API. All calls must be signed requests of a device, except the procedures in
// the calls of authenticate below: each of them has its own credential (a token, a request key, a ServiceAccount token),
// or gives only public data (the manifests).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// A span for each API call (plans/12); the context of the caller is not trusted (a new trace with a link).
	var opts []connect.HandlerOption
	if s.tp != nil {
		if ic, err := otelconnect.NewInterceptor(otelconnect.WithTracerProvider(s.tp), otelconnect.WithoutMetrics()); err == nil {
			opts = append(opts, connect.WithInterceptors(ic))
		}
	}
	path, h := apiv1connect.NewEnrollServiceHandler(&enrollService{s}, opts...)
	mux.Handle(path, s.authenticate(h, apiv1connect.EnrollServiceEnrollProcedure,
		apiv1connect.EnrollServiceGetNetworkManifestsProcedure, apiv1connect.EnrollServiceBeginOidcEnrollProcedure,
		apiv1connect.EnrollServiceCompleteOidcEnrollProcedure, apiv1connect.EnrollServiceRequestAccessProcedure,
		apiv1connect.EnrollServiceGetAccessRequestProcedure, apiv1connect.EnrollServiceLeaveNetworkProcedure,
		apiv1connect.EnrollServiceListJoinDocumentsProcedure, apiv1connect.EnrollServiceEnrollWorkloadProcedure))
	path, h = apiv1connect.NewAgentServiceHandler(&agentService{s}, opts...)
	mux.Handle(path, s.authenticate(agentOnly(h)))
	path, h = apiv1connect.NewAdminServiceHandler(&adminService{s}, opts...)
	mux.Handle(path, s.authenticate(h))
	path, h = apiv1connect.NewChangeServiceHandler(&changeService{s}, opts...)
	mux.Handle(path, s.authenticate(h))
	path, h = apiv1connect.NewAuthServiceHandler(&authService{s}, opts...)
	mux.Handle(path, s.authenticate(h))
	path, h = apiv1connect.NewMonitorServiceHandler(&monitorService{s: s}, opts...)
	mux.Handle(path, s.authenticate(h))
	path, h = apiv1connect.NewConfigServiceHandler(&configService{s}, opts...) // plan 43
	mux.Handle(path, s.authenticate(h))
	path, h = apiv1connect.NewGatekeeperServiceHandler(&gatekeeperService{s}, opts...) // plan 79
	mux.Handle(path, s.authenticate(h))
	// Plan 56: the operator and the proxies of a Kubernetes cluster authenticate with their ServiceAccount tokens.
	path, h = apiv1connect.NewK8SServiceHandler(&k8sService{s}, opts...)
	mux.Handle(path, s.authenticate(h, apiv1connect.K8SServiceLoginProcedure, apiv1connect.K8SServiceGetClusterProcedure,
		apiv1connect.K8SServiceSubmitProcedure, apiv1connect.K8SServiceEnrollProxyProcedure))
	health := telemetry.HealthHandler(s.publicReady)
	mux.Handle("GET /healthz", health)
	mux.Handle("GET /readyz", health)
	return s.metrics.instrument(http.MaxBytesHandler(s.limitBody(mux), maxRequestBody))
}

// publicReady is Ready for the API port: no authentication, so the answer has no reason (S-597). The log has it, at most
// once each minute.
func (s *Server) publicReady(ctx context.Context) error {
	err := s.Ready(ctx)
	if err == nil {
		return nil
	}
	if s.limits.notReadyLog.Allow("", s.cfg.Now()) == 0 {
		s.log.Warn("the node is not ready", "error", err)
	}
	return errors.New("the log of the node has the reason")
}

// Ready reports whether the node can serve renewals (plans/12 /readyz): the state has a network, the state
// machine did not stop, and the CA is valid.
func (s *Server) Ready(ctx context.Context) error {
	if r, ok := s.cfg.Raft.(interface{ Err() error }); ok {
		if err := r.Err(); err != nil {
			return fmt.Errorf("the state machine stopped: %w", err)
		}
	}
	if _, err := s.network(ctx); err != nil {
		return fmt.Errorf("no network state: %w", err)
	}
	ca, err := s.signingCA(ctx)
	if err != nil {
		return err
	}
	if now := s.cfg.Now(); now.After(ca.Certificate().NotAfter()) || now.Before(ca.Certificate().NotBefore()) {
		return errors.New("the CA is not valid now")
	}
	// The feature gate refuses the features of this release until the state has the report of this binary.
	var version string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT binary_version FROM node_versions WHERE node_id = ?`,
		s.cfg.NodeID).Scan(&version); err != nil || version != Version {
		return fmt.Errorf("the version report of this node (%s) is not in the state yet", Version)
	}
	return nil
}

// device is the device of a signed request.
type device struct {
	id     string
	state  string
	ip4    netip.Addr
	ip6    netip.Addr
	osUser string // operating-system user in the request signature (empty for the agent itself)
	key    []byte // the signing key of the device
}

type deviceKey struct{}

func deviceFrom(ctx context.Context) *device {
	d, _ := ctx.Value(deviceKey{}).(*device)
	return d
}

// States in which a device can call the API. Suspended and revoked devices can not (plans/02).
var callerStates = map[string]bool{"active": true, "pending": true, "quarantined": true, "lapsed": true}

// inactiveAllowed reports whether a pending or quarantined device (only the bootstrap certificate, group
// mg:bootstrap) can call the procedure at path: the agent service (renewal of the bootstrap certificate,
// configuration, manifests, status, key rotation) and the enrollment status (ADR-0027 item 4).
func inactiveAllowed(path string) bool {
	return strings.HasPrefix(path, "/"+apiv1connect.AgentServiceName+"/") ||
		path == apiv1connect.EnrollServiceGetEnrollmentStatusProcedure
}

// lapsedAllowed reports whether a lapsed device (plan 32 §2.4) can call the procedure at path, in addition to the
// procedures of inactiveAllowed: the login with OIDC (it resumes the lapse) and WhoAmI.
func lapsedAllowed(path string) bool {
	switch path {
	case apiv1connect.AuthServiceBeginOidcLoginProcedure, apiv1connect.AuthServiceCompleteOidcLoginProcedure,
		apiv1connect.AuthServiceWhoAmIProcedure:
		return true
	}
	return false
}

// authenticate checks the signed request (plans/16) and puts the device into the context. Procedures in open can
// be called without a signature.
func (s *Server) authenticate(next http.Handler, open ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, p := range open {
			if r.URL.Path == p {
				next.ServeHTTP(w, r)
				return
			}
		}
		rb, ok := r.Body.(*readyBody) // limitBody read it (S-589)
		if !ok {
			http.Error(w, "request body", http.StatusInternalServerError)
			return
		}
		body := rb.bytes
		d, m, err := s.verifyRequest(r, body)
		if err != nil {
			s.refuse(r, "signature", err)
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		rb.release() // authenticated: the budget is for the requests before this point
		// Plan 43 §6.2, plan 79 §4.1: a machine identity calls only the procedures of its kind (fail closed).
		if m != nil {
			if !m.allowed(r.URL.Path) {
				s.log.Info("request of a machine identity refused", "path", short(r.URL.Path), "kind", string(m.kind),
					"name", m.name)
				http.Error(w, "a "+string(m.kind)+" can not call this procedure", http.StatusForbidden)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			ctx := context.WithValue(r.Context(), machineKey{}, m)
			if m.proposer != nil {
				ctx = context.WithValue(ctx, proposerKey{}, m.proposer)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if d.state != "active" && !inactiveAllowed(r.URL.Path) && !(d.state == "lapsed" && lapsedAllowed(r.URL.Path)) {
			s.log.Info("request of an inactive device refused", "path", short(r.URL.Path), "device", d.id, "state", d.state)
			http.Error(w, "the device is "+d.state+": only the agent service", http.StatusForbidden)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		ctx := context.WithValue(r.Context(), deviceKey{}, d)
		sess, err := s.verifySessionHeader(r, d)
		if err != nil {
			// The request of the device is valid; the session is not (another device, another network, expired):
			// the request goes on without a session (as without the header), and a procedure that needs a session
			// gives the reason (a bug of release 0.16: a bare 401 for all requests, also whoami and logout).
			s.log.Info("session ignored", "path", short(r.URL.Path), "device", d.id, "error", err)
			sess, ctx = nil, context.WithValue(ctx, sessionRefusedKey{}, err.Error())
		}
		if sess != nil {
			ctx = context.WithValue(ctx, sessionKey{}, sess)
			ctx = context.WithValue(ctx, signedSessionKey{}, r.Header.Get(SessionHeader))
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) verifyRequest(r *http.Request, body []byte) (*device, *machineCaller, error) {
	ctx := r.Context()
	var d *device
	var mach *machineCaller
	var lookupErr error
	lookup := func(id sign.KeyID) (sign.PublicKey, bool) {
		var key []byte
		var ip4, ip6 string
		dd := &device{}
		err := s.cfg.State.QueryRowContext(ctx, `SELECT id, state, signing_pubkey, ip4, ip6 FROM devices
			WHERE signing_key_id = ?`, id[:]).Scan(&dd.id, &dd.state, &key, &ip4, &ip6)
		if errors.Is(err, sql.ErrNoRows) { // a device of the local queue (question 100)
			if view, verr := s.view(ctx); verr == nil && view != s.cfg.State {
				err = view.QueryRowContext(ctx, `SELECT id, state, signing_pubkey, ip4, ip6 FROM devices
					WHERE signing_key_id = ?`, id[:]).Scan(&dd.id, &dd.state, &key, &ip4, &ip6)
			}
		}
		if errors.Is(err, sql.ErrNoRows) { // plan 43 §6.3, plan 79 §4.1: a machine identity (no device has the key)
			m, perr := s.lookupMachine(ctx, id)
			if perr == nil {
				mach = m
				return m.key, true
			}
			if !errors.Is(perr, sql.ErrNoRows) {
				lookupErr = perr
			}
			return sign.PublicKey{}, false
		}
		if err != nil {
			lookupErr = err
			return sign.PublicKey{}, false
		}
		if !callerStates[dd.state] {
			lookupErr = fmt.Errorf("device %s is %s", dd.id, dd.state)
			return sign.PublicKey{}, false
		}
		dd.ip4, _ = netip.ParseAddr(ip4)
		dd.ip6, _ = netip.ParseAddr(ip6)
		dd.key = key
		d = dd
		return sign.DeviceKey(key), true
	}
	h, err := s.verifier.Verify(r.Header.Get(sign.RequestHeaderName), r.Method, r.URL.Path, body, lookup)
	if err != nil {
		if lookupErr != nil {
			return nil, nil, fmt.Errorf("%w: %v", err, lookupErr)
		}
		return nil, nil, err
	}
	if mach != nil {
		return nil, mach, nil
	}
	d.osUser = h.OSUser
	// Through Nebula, the source address must be the address of the device (plans/16). A request from the
	// underlay (enrollment endpoint, HTTPS fallback) has an address outside the overlay networks.
	if err := s.checkSource(ctx, r.RemoteAddr, d); err != nil {
		return nil, nil, err
	}
	return d, nil, nil
}

func (s *Server) checkSource(ctx context.Context, remote string, d *device) error {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return fmt.Errorf("remote address %q", remote)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("remote address %q", remote)
	}
	addr = addr.Unmap()
	n, err := s.network(ctx)
	if err != nil {
		return err
	}
	if (n.cidr4.Contains(addr) && addr != d.ip4) || (n.cidr6.Contains(addr) && addr != d.ip6) {
		return fmt.Errorf("overlay source %s is not the address of device %s", addr, d.id)
	}
	return nil
}

// networkInfo is the network row.
type networkInfo struct {
	id, name, zone string
	cidr4, cidr6   netip.Prefix
}

func (s *Server) network(ctx context.Context) (*networkInfo, error) {
	n := &networkInfo{}
	var c4, c6 string
	if err := s.cfg.State.QueryRowContext(ctx, `SELECT id, name, dns_zone, cidr4, cidr6 FROM networks`).
		Scan(&n.id, &n.name, &n.zone, &c4, &c6); err != nil {
		return nil, err
	}
	var err error
	if n.cidr4, err = netip.ParsePrefix(c4); err != nil {
		return nil, err
	}
	if n.cidr6, err = netip.ParsePrefix(c6); err != nil {
		return nil, err
	}
	return n, nil
}

// apply puts a node command into the Raft log and maps the results to API errors.
// seal adds the seal of this node to an entry (F08 and F20 of the security review): its ID, its time, and its
// signature over the whole envelope (purpose raft-envelope). Older nodes ignore the new fields; the state machine
// needs the seal when all nodes have the feature (fsm/seal.go).
func (s *Server) seal(entry []byte) ([]byte, error) {
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(entry, env); err != nil {
		return nil, err
	}
	env.Submitter, env.SubmittedMs, env.SubmitterSignatures = s.cfg.NodeID, s.cfg.Now().UnixMilli(), nil
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(env)
	if err != nil {
		return nil, err
	}
	signed, err := sign.Sign(sign.PurposeRaftEnvelope, body, s.signer)
	if err != nil {
		return nil, err
	}
	env.SubmitterSignatures = signed.GetSignatures()
	return proto.Marshal(env)
}

func (s *Server) apply(ctx context.Context, entry []byte) error {
	res, err := s.raftApply(ctx, entry)
	if err != nil {
		s.log.Error("raft apply", "error", err)
		return connect.NewError(connect.CodeUnavailable, errors.New("the cluster can not accept the change now"))
	}
	if res.Rejected() {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New(res.Reason))
	}
	return nil
}

// agentOnly refuses an AgentService call with an operating-system user in the request signature (S-70,
// SR-2026-12-03): such a request comes from a frontend through the agent socket, not from the agent itself, and a user
// of the host must not report, renew or read the configuration as the device.
func agentOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d := deviceFrom(r.Context()); d != nil && d.osUser != "" {
			http.Error(w, "the AgentService is only for the agent of the device", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
