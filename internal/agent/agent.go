// Package agent is the agent of an enrolled device (plans/18): `magrathea join` and `magrathea agent`.
//
//	<dir>/keys/nebula.key        Nebula key (X25519), 0640 (Nebula reads it); with the credentials (ADR-0062):
//	<dir>/keys/nebula.key.enc    encrypted with the wrapping key nebula-key, 0640
//	<dir>/keys/signing.key       device signing key (Ed25519, PKCS#8 PEM), 0600; with the credentials:
//	<dir>/keys/signing.key.enc   encrypted with the wrapping key agent-key, 0600
//	<dir>/agent-key.cred, nebula-key.cred, key-protection
//	                             the wrapping keys (systemd credentials of root) and their seal (tpm or host)
//	<dir>/trust/manifests/<v>.pb the verified manifest chain (plans/16); the fingerprint is in agent.json
//	<dir>/agent.json             device ID, network, node, endpoints, pins, last state
//	<dir>/generations/<n>/       nebula.yml host.crt bootstrap.crt operational.crt ca.crt bundle.pb
//	<dir>/current, previous      symlinks (internal/generation)
package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/capture"
	"github.com/scm2342/magrathea/internal/connstat"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/hostnet"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/polkit"
	"github.com/scm2342/magrathea/internal/ratelimit"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"
)

// State is the content of agent.json.
type State struct {
	DeviceID        string   `json:"device_id"`
	DeviceName      string   `json:"device_name"`
	NetworkName     string   `json:"network_name"`
	Fingerprint     string   `json:"network_fingerprint"` // hex: the trust anchor (plans/16)
	NodeID          string   `json:"node_id"`             // target of the signed requests (Phase 1: one node)
	Endpoints       []string `json:"endpoints"`           // https://host:port on the underlay
	Pins            [][]byte `json:"pins"`
	ManifestVersion uint64   `json:"manifest_version"`
	DeviceState     string   `json:"device_state"`
	// VerificationCode is the code of the join (plan 67 B11): the status shows it while the device waits.
	VerificationCode string `json:"verification_code,omitempty"`
	APIPort          int    `json:"api_port"`        // port of the API on the overlay address of the node
	KeyEpoch         uint64 `json:"key_epoch"`       // epoch of the current keys (key rotation, plans/16)
	KeysCreatedMs    int64  `json:"keys_created_ms"` // time of the current keys
	// JoinedBy is the UID of the user of the socket who joined the host (ADR-0070, P-02: that user may switch and
	// forget); empty: root, the agent or a frontend without the socket joined it.
	JoinedBy string `json:"joined_by,omitempty"`
	// FailedConfigHash (hex) is a configuration that failed the dead-man check (plans/18). The agent does not
	// apply it again; the long-poll waits for another configuration.
	FailedConfigHash string `json:"failed_config_hash,omitempty"`
	// Exit is the exit node selection of the user (plans/24): a name, "off", or empty (the default of the mode).
	Exit string `json:"exit,omitempty"`
	// ManifestConfirmedMs is the time of the newest valid freshness statement of the voters for the current
	// manifest (ADR-0043); 0: none yet (for example, nodes before release 0.14).
	ManifestConfirmedMs int64 `json:"manifest_confirmed_ms,omitempty"`
	// ManifestConfirmedVersion is the manifest version of that statement: after a new manifest, the time stays (the
	// 7 days count from the last confirmation) until the voters confirm the new version.
	ManifestConfirmedVersion uint64 `json:"manifest_confirmed_version,omitempty"`
	// UpdateRefused: the server nodes refused the last renewal, because this agent lacks an enabled device feature
	// (question 174): their message. Empty after a renewal.
	UpdateRefused string `json:"update_refused,omitempty"`
	// RenewalRefused: the server nodes refused the last renewal because the device is idle or its confirmation is
	// due (release 0.28, plan 35): their reason. ConfirmDueMs and UserDevice are from the last renewal.
	RenewalRefused string `json:"renewal_refused,omitempty"`
	ConfirmDueMs   int64  `json:"confirm_due_ms,omitempty"`
	UserDevice     bool   `json:"user_device,omitempty"`
	// Plan 68 §4.5, §4.6 (ADR-0099): the confirmation limit and its layer and the owner from the last renewal; the
	// machine-readable reason of RenewalRefused and the time of the last refusal (the agent asks again at most each
	// refusalRetry).
	ConfirmLimitMs int64  `json:"confirm_limit_ms,omitempty"`
	ConfirmLayer   string `json:"confirm_layer,omitempty"`
	OwnerLogin     string `json:"owner_login,omitempty"`
	RefusedReason  string `json:"refused_reason,omitempty"`
	RefusedMs      int64  `json:"refused_ms,omitempty"`
	// Debug is the debug session that this agent signed last (release 0.17), and the permanent MCP consent.
	Debug DebugState `json:"debug,omitzero"`
	// Carrier and Locked are the device grants that this device accepted (release 0.40, plan 47 §6.2, §6.3).
	Carrier *DeviceGrantCopy `json:"carrier,omitempty"`
	Locked  *DeviceGrantCopy `json:"locked_settings,omitempty"`
	// Reporting is the reporting grant that this device accepted (release 0.53, plan 65 §3.4): the agent sends only
	// what this copy permits. Content is the sign.v1.ReportingGrant; NarrowedMs: the agent accepted a narrower version
	// itself (the notice to the user).
	Reporting *ReportingCopy `json:"reporting,omitempty"`
	// GrantReports are the signed withdrawals of a grant whose report to a node failed (S-226): sent again.
	GrantReports [][]byte `json:"grant_reports,omitempty"`
	// ProofAudiences are the audiences for which the user consented to proofs of the device ID (release 0.60, plan 79
	// §4.11): magrathea device prove asks one time for each; -forget withdraws it.
	ProofAudiences []string `json:"proof_audiences,omitempty"`
}

// Options configure the agent.
type Options struct {
	Dir          string
	NebulaSocket string // control socket of magrathea-nebula; default defaultNebulaSocket
	// NebulaRunDir is the runtime folder of magrathea nebula (its status files of the firewall and of the DNS); default:
	// the folder of NebulaSocket. Windows: the control socket is a named pipe (plan 52 step e), not a file in it.
	NebulaRunDir string
	NebulaGroup  string // group of the control socket
	// WGBridgeStatusDir is the folder of the status files of the WireGuard bridges (plan 58 §6); default
	// wgbridge.StatusDir.
	WGBridgeStatusDir string
	// ServicesStatusDir is the runtime folder of the unit magrathea-services (the state of each proxy, S-430); default
	// devservice.StatusDir.
	ServicesStatusDir string
	TunDev            string // default defaultTunDev ("mg0"; macOS: empty, the system decides)
	LogLevel          string
	SocketPath        string // agent socket for local frontends (plans/13); empty: none
	SocketGroup       string // group of the users that can use the socket
	// SettingsGroup is the group of the users that can change the settings of this host through the socket (the
	// overrides, the advanced mode, the exit node; F26 of the security review). Root and the user of the agent can
	// always. Empty: only these.
	SettingsGroup string
	// Switcher stops and starts Nebula for the switch of the user (ADR-0066); nil: this mode has no switch.
	Switcher Switcher
	// AndroidVpn gives the kill switch of Android for the posture report (release 0.35, plan 28); nil: not Android.
	// The function returns nil until the app read the switches.
	AndroidVpn func() *apiv1.AndroidVpn
	// ExitFallBack gives the exit node whose traffic goes directly (plan 72; the Android core); nil: the status file of
	// magrathea nebula in NebulaRunDir.
	ExitFallBack func() string
	// JoinFile is the join file of the declarative join (magrathea-agent-join); "Forget network" names it, so that
	// root can delete it (P-07). Empty: none.
	JoinFile string
	// IdentityDir is the folder of the manifest chain for the verifiers of the signed identity on this host (plan 71 §6;
	// empty: none). Each user can read it.
	IdentityDir string
	// Polkit: polkit decides the calls of the users that are not root, the user of the agent or a member of the
	// groups; the socket then has the mode 0666 (ADR-0069). False: the groups only (mode 0660).
	Polkit   bool
	Log      *slog.Logger
	Now      func() time.Time
	Registry prometheus.Registerer // metrics (plans/12); nil: not exported
	DeadMan  time.Duration         // dead-man check of a new configuration (plans/18); 0: 60 s; < 0: off
	// ListenPort: a fixed UDP port of Nebula from the local installation (release 0.28, plan 36: the NixOS option
	// nebulaPort); it wins over the client setting listen.port. 0: the setting decides.
	ListenPort int
	NoDNS      bool // the device turns the overlay DNS off (plans/21)
	DNSPort    int  // port of the stub resolver; 0: zone.StubPort (53; macOS: a high port)
	// The platform (plan 28). Nil: the files in <dir>/keys and magrathea-nebula through NebulaSocket.
	Keys   Keys
	Nebula Nebula
	// ServicesKey is the wrapping key of the keys of the services of this host (plan 61 §5, R-06); nil: the
	// credential services-key of the unit, if any.
	ServicesKey []byte
	// NoStub: the agent does not run the stub resolver; the platform answers the queries of the zone from dns.json
	// (Android: the core in the TUN, because an app can not bind port 53).
	NoStub bool
	// HostNetwork gives the host configuration for the scope network of the debug mode and the overlap check
	// (question 535); nil: the agent reads the current generation and the interfaces of the host (hostnet.Collect).
	// Android: the core gives the settings of the VpnService and the networks of the underlay from the app.
	HostNetwork func() *hostnet.Report
	// Connects gives the new tunnels of this device (plan 65 §2; the Android core: its recorder). Nil: the file of
	// magrathea nebula in NebulaRunDir.
	Connects func() []connstat.Connect
	// Capture is the local diagnostic capture of the process (the Android core: one writer for all its agents); nil:
	// the agent opens the folder capture of Dir.
	Capture *capture.Capture
	// CaptureChanged gets each start and end of a local diagnostic capture (plan 75; the Android core: logcat).
	CaptureChanged func(active bool)
	// PowerSave reports whether the battery saver of the phone is on (Android, plan 65 §3.4): no report then; the next
	// report has the values since the last one. nil: never.
	PowerSave func() bool
	// LogRing is the ring of the scope logs of the platform (Android: the lines of the core and of Nebula go there too;
	// question 535); Log must write into it (LogRing.Handler). Nil: the agent has its own ring of its own lines.
	LogRing *LogRing
	// UnderlayOnly: the API calls go only to the underlay endpoints, and the dead-man check needs only the tunnel
	// to a lighthouse. Android: the app is outside its own VPN (spike exit-node), so it can not reach the overlay.
	UnderlayOnly bool
}

// Agent is an enrolled (or new) device.
type Agent struct {
	own localUser // the user of the agent (magrathea up: the user); it can change the settings
	// onboardOwner is the user of the socket of the current guided onboarding (S-52: the owner of an access request);
	// nil: no socket.
	onboardOwner atomic.Pointer[string]
	authz        authz // the checks of the socket calls (ADR-0069)
	// The switch (ADR-0066): one change at a time; the loop waits on switchCh; startPending: start Nebula after the
	// next step; stepCancel stops a running step at a disconnect.
	switchMu     sync.Mutex
	switchCh     chan struct{}
	startPending atomic.Bool
	stepCancel   atomic.Pointer[context.CancelFunc]
	lastReportFn func(context.Context) // tests: the last report before a disconnect
	// "Forget network" (plan 41 §2.2): forgetting stops the loop before the deletion; runStop ends Run after it.
	forgetting atomic.Bool
	runStop    atomic.Pointer[context.CancelFunc]
	mu         sync.RWMutex    // the chain and the manifest version: the loop writes, the socket reads
	clock      apiclient.Clock // clock of the node - local clock: the time of signed requests (plans/16)
	opt        Options
	gens       generation.Store
	state      *State
	sign       sign.Signer
	keys       Keys
	nebula     Nebula
	chain      *manifest.Chain
	log        *slog.Logger
	m          *metrics
	probe      func(context.Context, *client) error // dead-man probe (tests); nil: overlayProbe
	// renewFn is the renewal of Step (tests: a refusal, S-26); nil: renew.
	renewFn func(context.Context, *client) error
	// keyStatementsFn is the call GetOwnKeyStatements of the proof of the device ID (tests: a fake node); nil: the call
	// to a server node.
	keyStatementsFn func(context.Context) (*apiv1.GetOwnKeyStatementsResponse, error)
	// renewRPC is the call Renew of renew (tests: a fake node); nil: the call to a server node.
	renewRPC func(ctx context.Context, c *client, req *apiv1.RenewRequest) (*apiv1.RenewResponse, error)
	// renewForce: RenewNow asked for a renewal at once (plan 68 §4.6); renewWoken: the loop starts the next step
	// without the backoff.
	renewForce, renewWoken atomic.Bool
	// pollCancel ends the running long-poll of the configuration (RenewNow, S-549: not the step, so that a renewal,
	// a key rotation and the dead-man check of a new configuration always complete).
	pollCancel atomic.Pointer[context.CancelFunc]
	// lastRenewNow is the time (ms) of the last RenewNow with an effect (S-548: at most one in renewNowWindow).
	lastRenewNow atomic.Int64
	// markProbeAt is the time of the last question for the limit with the mark of connection.end_session (S-550).
	markProbeAt time.Time
	// renewFailedMs is the time of the first renewal try without an answer of a server node since the last answer
	// (0: the last try got one; S-556, the status).
	renewFailedMs atomic.Int64
	// watchCalls counts the long-polls of the configuration (tests: the step after a refused renewal polls).
	watchCalls atomic.Int64
	stub       *zone.Stub // the stub resolver of the overlay zone (plans/21)
	// reloadPending: the last reload of Nebula failed (Nebula was starting); keepReloaded tries again.
	reloadPending    atomic.Bool
	lastReport       atomic.Int64 // the last status report with the posture (unix ms; plans/24)
	reportedFirewall atomic.Value // the firewall status of the last posture report (plan 54; a string)
	reportedRuns     atomic.Value // the states of the bridges and proxies of the last posture report (S-430)
	genMu            sync.Mutex   // one writeGeneration at a time (the loop, and SetExit from the socket)
	bridgeCerts      sync.Map     // bridge ID → the new certificate of its identity (plan 58; wgbridge.go)
	serviceCerts     sync.Map     // service identity ID → its new certificate (plan 61; services.go)
	// The signed identity of the services (plan 71 §4): service identity ID → its newest statement; the limit of the
	// early calls (only the loop uses it); the server node where the next early renewal starts.
	serviceStatements sync.Map
	serviceEarly      devservice.Early
	earlyNode         atomic.Int64
	identityChainAt   uint64                                      // the version of the manifest of the written chain file (identitychain.go)
	serviceKeysSent   sync.Map                                    // service identity ID → the key that this run recorded, until the configuration has it (plan 61; services.go)
	backendsMu        sync.Mutex                                  // the file of the local backends of the services (services_local.go)
	bridgeSent        sync.Map                                    // peer ID → the last reported handshake in ms (plan 58 §6; wgbridge.go)
	unsafeTry         time.Time                                   // the last renewal for the unsafe networks of a gateway (plans/24)
	dnsCh             chan struct{}                               // a new dns.json
	lastNode          atomic.Value                                // string: the server node of the last successful API call (plans/23)
	lastBase          atomic.Value                                // answeredBase: the address of the last successful API call and its time
	keysErr           error                                       // ADR-0062: the credentials of the unit can not be read
	oldVoters         sync.Map                                    // node ID -> time.Time: a node that served an older manifest as an old voter (ADR-0063)
	testTargets       func([]target) []target                     // tests: changes the targets
	grantSend         func(context.Context, *signv1.Signed) error // tests: sends a grant record; nil: a node
	serviceReqMu      sync.Mutex                                  // one request of a service at a time (services_local.go)
	serviceReqMs      int64                                       // the time of the last request of a service (later than each earlier one)
	// unixCheck checks the directories of a unix socket backend (nil: devservice.CheckUnixDirs; tests set it).
	unixCheck func(path string, owner uint32) error
	// epochRenewAt is the time of the renewal after a change of only an mg:epoch- group (plan 77 §4.1; zero: none).
	epochRenewAt time.Time
	// epochJitter gives the random delay of that renewal (nil: up to epochDelay; tests set it).
	epochJitter func() time.Duration
	// requestService sends a signed request of a service to a server node (nil: a client of the agent; tests set it).
	requestService func(ctx context.Context, signed *signv1.Signed) (*apiv1.RequestServiceResponse, error)
	// rediscoveredAt: the last search for nodes with new keys (unix ms; rediscover).
	rediscoveredAt atomic.Int64
	// The agreement of a second node (ADR-0043). peers returns the other nodes of the manifest, peerBundle the
	// bundle of one of them (tests replace both). pending is a new bundle that no second node confirmed yet.
	peers       func(from string) []string
	peerBundle  func(ctx context.Context, c *client, node string) (*apiv1.ConfigBundle, error)
	saveMu      sync.Mutex // one saveState at a time
	refusedHash []byte     // the hash of the last bundle that the checks refused: the long-poll waits for another one
	pending     *apiv1.ConfigBundle
	pendingFrom string
	pendingAt   time.Time
	// The manifests from a second node (F06 of plan 30): peerManifests asks one node (tests replace it).
	peerManifests func(ctx context.Context, c *client, node string, since uint64) ([]*signv1.Signed, *signv1.Signed, error)
	manifestAt    time.Time
	manifestTurn  int
	// The debug mode (release 0.17): the newest log lines, and the queries.
	logs  *logRing
	debug debugRun
	// capture is the local diagnostic capture (plan 75; capture.go); nil until openCapture.
	capture atomic.Pointer[capture.Capture]
	// pathReports: the node asked for the paths of the tunnels (release 0.25, plan 34, ADR-0056; the network setting).
	pathReports atomic.Bool
	// reports: the node takes reports (plan 65 §3.4); sending: the reports of the loop (only the loop uses it).
	reports atomic.Bool
	sending reportRun
	// reportReads are the reads of the identified values of this device in the last 24 hours (plan 65 §4), from the
	// last list of the grants: the notification of the tray and the app.
	reportReads atomic.Pointer[[]*localv1.LocalReportRead]
}

// nebulaSocketDefault is defaultNebulaSocket; the tests set a path that does not exist (they never use the host).
var nebulaSocketDefault = defaultNebulaSocket

// New returns the agent of the directory. Load reads an existing enrollment.
func New(opt Options) *Agent {
	if opt.NebulaSocket == "" {
		opt.NebulaSocket = nebulaSocketDefault
	}
	if opt.NebulaRunDir == "" {
		opt.NebulaRunDir = filepath.Dir(opt.NebulaSocket)
	}
	if opt.TunDev == "" {
		opt.TunDev = defaultTunDev
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.DNSPort == 0 {
		opt.DNSPort = zone.StubPort
	}
	var keysErr error
	if opt.Keys == nil {
		// ADR-0062: the wrapping keys of the credentials of the unit (systemd), or of the root supervisor of macOS
		// through a pipe (ADR-0080), or DPAPI blobs of Windows (plan 52 §4): the encrypted keys; else plain files.
		signing, nebula, err := credentialKeys(os.Getenv("CREDENTIALS_DIRECTORY"))
		if err == nil && signing == nil {
			signing, nebula, err = supervisorKeys()
		}
		if err == nil && signing == nil {
			signing, nebula, err = dpapiKeys(opt.Dir, platformProtector)
		}
		switch {
		case err != nil:
			keysErr = err
			opt.Keys = FileKeys{Dir: filepath.Join(opt.Dir, "keys")}
		case signing != nil:
			opt.Keys = SealedKeys{Dir: filepath.Join(opt.Dir, "keys"), Signing: signing, Nebula: nebula}
		default:
			opt.Keys = FileKeys{Dir: filepath.Join(opt.Dir, "keys")}
		}
	}
	if opt.ServicesKey == nil {
		sk, err := servicesKey(os.Getenv("CREDENTIALS_DIRECTORY"))
		if err != nil {
			keysErr = errors.Join(keysErr, err)
		}
		opt.ServicesKey = sk
	}
	if opt.Nebula == nil {
		opt.Nebula = ctlNebula{socket: opt.NebulaSocket}
	}
	ring, log := &logRing{}, opt.Log
	if opt.LogRing != nil { // the log of the platform writes into its ring already (question 535)
		ring = &opt.LogRing.r
	} else {
		log = slog.New(newRingHandler(opt.Log.Handler(), ring))
	}
	a := &Agent{opt: opt, keys: opt.Keys, nebula: opt.Nebula, gens: generation.Store{Base: opt.Dir},
		log: log, stub: zone.NewStub(), dnsCh: make(chan struct{}, 1),
		own: ownUser(), logs: ring, debug: debugRun{known: map[string]bool{}}, keysErr: keysErr}
	a.switchCh = make(chan struct{}, 1)
	a.authz = authz{refused: &ratelimit.Bucket{Burst: 1, Every: 10 * time.Second}, procStart: polkit.ProcStartTime, cache: map[string]time.Time{}, busy: map[string]int{}, now: opt.Now,
		joinedRule: joinedUserRule}
	if opt.Polkit {
		a.authz.pk = &polkit.Checker{}
	}
	a.m = newMetrics(a, opt.Registry)
	return a
}

// nebulaKeyPath is the key file in the configuration of Nebula: the encrypted file with the sealed keys (magrathea
// nebula decrypts it, ADR-0062).
func (a *Agent) nebulaKeyPath() string {
	if _, ok := a.keys.(SealedKeys); ok {
		return a.path("keys", SealedNebula)
	}
	return a.path("keys", "nebula.key")
}

func (a *Agent) path(p ...string) string { return filepath.Join(append([]string{a.opt.Dir}, p...)...) }

// ErrNotEnrolled means that the directory has no enrollment.
var ErrNotEnrolled = errors.New("agent: not joined; use magrathea join")

// Load reads the state, the signing key and the manifest chain, and verifies the chain against the fingerprint.
func (a *Agent) Load() error {
	b, err := os.ReadFile(a.path("agent.json"))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotEnrolled
	}
	if err != nil {
		return err
	}
	st := &State{}
	if err := json.Unmarshal(b, st); err != nil {
		return fmt.Errorf("agent.json: %w", err)
	}
	if a.keysErr != nil {
		return a.keysErr
	}
	// ADR-0062: the plain keys of an earlier release (or of a time before the credentials) are encrypted now; the
	// configuration of Nebula then names the encrypted key.
	migrated := false
	if sk, ok := a.keys.(SealedKeys); ok {
		for _, slot := range []string{SlotCurrent, SlotNext} {
			m, err := sk.migrate(slot)
			if err != nil {
				return err
			}
			migrated = migrated || m
		}
		if migrated {
			a.log.Info("the keys of the device are encrypted with the wrapping keys of the credentials (ADR-0062)")
		}
	}
	signer, err := a.keys.Signer(SlotCurrent)
	if err != nil {
		return err
	}
	fp, err := hex.DecodeString(st.Fingerprint)
	if err != nil {
		return err
	}
	chain, err := a.loadChain(fp)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.state, a.sign, a.chain = st, signer, chain
	a.mu.Unlock()
	if err := a.loadKeyState(); err != nil {
		return err
	}
	if migrated {
		return a.rewrite(a.currentBundle())
	}
	return nil
}

// loadChain verifies the stored manifests from version 1 (plans/16: the agent refuses an older manifest).
func (a *Agent) loadChain(fp []byte) (*manifest.Chain, error) {
	entries, err := os.ReadDir(a.path("trust", "manifests"))
	if err != nil {
		return nil, err
	}
	var versions []int
	for _, e := range entries {
		var v int
		if _, err := fmt.Sscanf(e.Name(), "%d.pb", &v); err == nil {
			versions = append(versions, v)
		}
	}
	sort.Ints(versions)
	var chain *manifest.Chain
	for i, v := range versions {
		b, err := os.ReadFile(a.path("trust", "manifests", strconv.Itoa(v)+".pb"))
		if err != nil {
			return nil, err
		}
		s := &signv1.Signed{}
		if err := proto.Unmarshal(b, s); err != nil {
			return nil, err
		}
		if i == 0 {
			chain, err = manifest.New(s, fp)
		} else {
			err = chain.Append(s)
		}
		if err != nil {
			return nil, fmt.Errorf("agent: stored manifest %d: %w", v, err)
		}
	}
	if chain == nil {
		return nil, errors.New("agent: no stored manifest")
	}
	return chain, nil
}

// addManifests verifies and stores new manifests. The caller saves the state (agent.json): join saves it last,
// because the path unit of the agent starts the agent when agent.json exists.
func (a *Agent) addManifests(ms []*signv1.Signed) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range ms {
		m := &signv1.Manifest{}
		if err := proto.Unmarshal(s.GetBody(), m); err != nil {
			return err
		}
		if m.GetVersion() <= a.chain.Current().GetVersion() {
			continue
		}
		if err := a.chain.Append(s); err != nil {
			return err
		}
		b, err := proto.Marshal(s)
		if err != nil {
			return err
		}
		if err := generation.WriteFileAtomic(a.path("trust", "manifests", fmt.Sprintf("%d.pb", m.GetVersion())), b, 0o640); err != nil {
			return err
		}
		a.state.ManifestVersion = m.GetVersion()
	}
	return nil
}

func (a *Agent) saveState() error {
	a.saveMu.Lock() // the loop and the socket save the state
	defer a.saveMu.Unlock()
	b, err := json.MarshalIndent(a.state, "", "  ")
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(a.path("agent.json"), b, 0o640)
}

// certs are the certificates of the current generation.
type certs struct {
	bootstrap, operational []byte
}

func (a *Agent) currentCerts() certs {
	var c certs
	c.bootstrap, _ = a.gens.Read("bootstrap.crt")
	c.operational, _ = a.gens.Read("operational.crt")
	return c
}

func (a *Agent) currentBundle() *apiv1.ConfigBundle {
	b, err := a.gens.Read("bundle.pb")
	if err != nil {
		return nil
	}
	cb := &apiv1.ConfigBundle{}
	if proto.Unmarshal(b, cb) != nil {
		return nil
	}
	return cb
}

// usable reports whether a certificate is valid at now for at least margin.
func usable(pemBytes []byte, now time.Time, margin time.Duration) bool {
	if len(pemBytes) == 0 {
		return false
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	return err == nil && now.After(c.NotBefore()) && now.Add(margin).Before(c.NotAfter())
}

// bootstrapMargin: the agent installs the bootstrap certificate this long before the operational certificate
// expires (plans/18: 2 minutes, plus the known clock error).
const bootstrapMargin = 2 * time.Minute

// writeGeneration makes a new generation from a configuration bundle and certificates, and reloads Nebula. The
// host certificate is the operational certificate while it is usable, else the bootstrap certificate (spike
// two-certs).
func (a *Agent) writeGeneration(b *apiv1.ConfigBundle, c certs) (int, error) {
	a.genMu.Lock()
	defer a.genMu.Unlock()
	host := c.operational
	if !usable(c.operational, a.opt.Now(), bootstrapMargin) {
		host = c.bootstrap
	}
	// The client settings (plans/24): the bundle with the overrides that their rules permit.
	a.pruneLocked(b)
	eff := a.settingValues(b)
	exit, _ := exitChoice(b.GetExitOffer(), a.exitSelection(b))
	local := generation.Local{
		CA: a.gens.CurrentPath("ca.crt"), Cert: a.gens.CurrentPath("host.crt"), Key: a.nebulaKeyPath(),
		ControlSocket: a.opt.NebulaSocket, ControlGroup: a.opt.NebulaGroup, TunDev: a.opt.TunDev, LogLevel: a.opt.LogLevel}
	if e := eff["log.level"]; e.Source != "default" {
		local.LogLevel = settings.String(e.Value)
	}
	a.enforceCapture(b) // plan 75 §7: debug.capture deny stops a running capture
	if a.captureActive() {
		local.CaptureLogLevel = cmp.Or(local.LogLevel, "info") // S-652: the ring of the debug mode keeps this level
		local.LogLevel = "debug"                               // plan 75 §4: the level of the capture
		local.Capture = true                                   // magrathea nebula writes the stream file
	}
	if e := eff["tun.mtu"]; e.Source != "default" {
		local.MTU, _ = strconv.Atoi(e.Value)
	}
	local.NoRelays = settings.String(eff["relay.use"].Value) == "off"
	local.NoPunchy = settings.String(eff["punchy"].Value) == "off"
	local.ListenPort, _ = strconv.Atoi(eff["listen.port"].Value)
	if a.opt.ListenPort > 0 {
		local.ListenPort = a.opt.ListenPort // the local installation (release 0.28)
	}
	local.Advertise = settings.Strings(eff["listen.advertise"].Value)
	unused := settings.Strings(eff["routes.unused"].Value)
	forced := settings.Strings(eff["routes.forced"].Value)
	for _, r := range b.GetRoutes() {
		if slices.Contains(unused, r.GetName()) {
			local.RemoveRoutes = append(local.RemoveRoutes, r.GetCidrs()...)
		}
		if slices.Contains(forced, r.GetName()) {
			local.Forced = append(local.Forced, r.GetCidrs()...)
		}
	}
	if exit != nil {
		local.Exit = &generation.ExitRoute{IP4: exit.GetIp4(), IP6: exit.GetIp6(), Mark: gateway.Mark}
	} else if add := settings.Strings(eff["routes.additional"].Value); len(add) > 0 && len(b.GetExitOffer().GetExitNodes()) > 0 {
		// Without the full tunnel: these networks through the first offered exit node.
		e := b.GetExitOffer().GetExitNodes()[0]
		for _, c := range add {
			via := e.GetIp4()
			if p, err := netip.ParsePrefix(c); err == nil && p.Addr().Is6() {
				via = e.GetIp6()
			}
			if via != "" {
				local.Additional = append(local.Additional, generation.Route{Route: c, Via: via})
			}
		}
	}
	// Only the allowed settings of the node (ADR-0043): its YAML again from the type.
	clean, err := deviceConfig(b)
	if err != nil {
		return 0, err
	}
	yml, err := generation.Complete(clean, local)
	if err != nil {
		return 0, err
	}
	// The CA bundle of the verified manifest, not of the node (F09 of plan 30).
	caBundle := b.GetCaBundle()
	a.mu.RLock()
	if a.chain != nil {
		if m := a.chain.CABundlePEM(); len(m) > 0 {
			if !bytes.Equal(m, caBundle) {
				a.log.Warn("the CA bundle of the node is not the one of the manifest; the agent uses the manifest",
					"manifest_version", a.chain.Current().GetVersion())
			}
			caBundle = m
		}
	}
	a.mu.RUnlock()
	raw, err := proto.Marshal(b)
	if err != nil {
		return 0, err
	}
	files := map[string][]byte{"nebula.yml": yml, "host.crt": host, "bootstrap.crt": c.bootstrap, "ca.crt": caBundle,
		"bundle.pb": raw, zone.FileName: a.dnsFile(b, host).Marshal(), gateway.FileName: a.routingFile(b, host).Marshal()}
	if len(c.operational) > 0 {
		files["operational.crt"] = c.operational
	}
	for name, content := range a.bridgeFiles(b) { // the WireGuard bridges of this host (plan 58 §9)
		files[name] = content
	}
	for name, content := range a.serviceFiles(b) { // the services of this host (plan 61 §5)
		files[name] = content
	}
	n, err := a.gens.Write(files)
	if err != nil {
		return 0, err
	}
	a.reloadNebula()
	select {
	case a.dnsCh <- struct{}{}:
	default:
	}
	a.log.Info("generation written", "generation", n, "config_version", b.GetConfigVersion(),
		"operational", len(c.operational) > 0 && string(host) == string(c.operational))
	return n, nil
}

// dnsFile makes dns.json for the generation (plans/21): the zone view of the bundle, the Nebula interface, and the
// overlay addresses of the host certificate (the stub resolver listens there).
func (a *Agent) dnsFile(b *apiv1.ConfigBundle, host []byte) *zone.File {
	v := b.GetDns()
	switch {
	case a.opt.NoDNS:
		return &zone.File{Mode: zone.ModeOff, Reason: "turned off on this device (magrathea agent -dns=false)"}
	case v.GetZone() == "":
		return &zone.File{Mode: zone.ModeOff, Reason: "the server node sends no zone view (older than release 0.4)"}
	}
	f := &zone.File{Mode: zone.ModeSplit, Zone: v.GetZone(), Dev: a.opt.TunDev}
	if c, _, err := cert.UnmarshalCertificateFromPEM(host); err == nil {
		for _, n := range c.Networks() {
			f.Addresses = append(f.Addresses, n.Addr().String())
			f.Networks = append(f.Networks, n.Masked().String()) // S-265: the stub answers only these
		}
	}
	if len(f.Addresses) == 0 {
		return &zone.File{Mode: zone.ModeOff, Reason: "no overlay address in the host certificate"}
	}
	for _, r := range v.GetRecords() {
		rec := zone.Record{Name: r.GetName(), Type: r.GetType(), Value: r.GetValue(), TTL: r.GetTtlS()}
		// S-457: zone.Parse refuses the whole file for one bad record; leave out only this record.
		if err := zone.CheckRecord(f.Zone, rec); err != nil {
			a.log.Warn("dns.json: a record of the zone view is left out", "error", err)
			continue
		}
		f.Records = append(f.Records, rec)
	}
	// The DNS settings (plans/24): the mode, the servers of the mode full, the search domains.
	eff := a.settingValues(b)
	switch settings.String(eff["dns.mode"].Value) {
	case "off":
		return &zone.File{Mode: zone.ModeOff, Reason: "the setting dns.mode is off (" + eff["dns.mode"].Source + ")"}
	case "full":
		for _, s := range settings.Strings(eff["dns.servers"].Value) {
			if !slices.Contains(f.Addresses, s) { // not the stub itself (a loop)
				f.Servers = append(f.Servers, s)
			}
		}
		if len(f.Servers) > 0 {
			f.Mode = zone.ModeFull
		} else {
			f.Reason = "the setting dns.mode is full, but dns.servers has no server: the mode split"
		}
	}
	// An exit node in use (plan 31, question 170): all names to dns.servers, not to the resolver of the local network.
	if f.Mode != zone.ModeOff {
		e, _ := exitChoice(b.GetExitOffer(), a.exitSelection(b))
		applyExitDNS(f, e != nil, settings.String(eff["exit.dns"].Value), settings.Strings(eff["dns.servers"].Value))
	}
	for _, d := range settings.Strings(eff["dns.search"].Value) {
		// In the mode split, only the zone goes to the stub resolver: a search domain outside it would fail.
		if f.Mode == zone.ModeFull || d == f.Zone || strings.HasSuffix(d, "."+f.Zone) {
			f.Search = append(f.Search, d)
		}
	}
	return f
}

// applyExitDNS changes the DNS of f while an exit node is in use (inUse; plan 31, question 170): with exitDNS
// "servers", or "default" and servers, all names go to the servers (the mode full), so that the resolver of the
// local network does not see them; "keep" leaves f. Without a server, the reason says that the local resolver gets
// the names. The mode full keeps its own servers.
func applyExitDNS(f *zone.File, inUse bool, exitDNS string, servers []string) {
	if !inUse || exitDNS == "keep" || f.Mode == zone.ModeFull {
		return
	}
	var use []string
	for _, s := range servers {
		if !slices.Contains(f.Addresses, s) { // not the stub itself (a loop)
			use = append(use, s)
		}
	}
	if len(use) == 0 {
		f.Reason = "an exit node is in use, but dns.servers has no server: the names outside the zone go to the " +
			"resolver of the local network (set dns.servers)"
		return
	}
	f.Mode, f.Servers, f.ExitFull = zone.ModeFull, use, true
	f.Reason = "an exit node is in use: all names go to dns.servers (exit.dns)"
}

// routingFile makes routing.json for the generation (plans/24): the routes of this host as a gateway, the Nebula
// interface, and the overlay networks of the host certificate (the sources of the NAT).
func (a *Agent) routingFile(b *apiv1.ConfigBundle, host []byte) *gateway.File {
	b = a.grantView(b) // plan 47 §6.2: only the roles of the own copy of the carrier grant
	f := &gateway.File{Dev: routingDev(a.opt.TunDev), Exit: b.GetExitNode()}
	if c, _, err := cert.UnmarshalCertificateFromPEM(host); err == nil {
		for _, n := range c.Networks() {
			f.Overlay = append(f.Overlay, n.Masked().String())
		}
	}
	f.WireGuard = b.GetWireguardRanges() // plan 58 §3
	for _, r := range b.GetGatewayRoutes() {
		f.Routes = append(f.Routes, gateway.Route{Name: r.GetName(), CIDRs: r.GetCidrs(), Routed: r.GetRouted(),
			SiteConnections: r.GetSiteConnections()})
	}
	if e, _ := exitChoice(b.GetExitOffer(), a.exitSelection(b)); e != nil {
		eff := a.settingValues(b)
		kill := settings.String(eff["exit.kill_switch"].Value)
		f.FullTunnel = &gateway.FullTunnel{Exit: e.GetName(), IP4: e.GetIp4(), IP6: e.GetIp6(),
			KillSwitch:        kill == "on" || (kill == "default" && b.GetExitOffer().GetMode() == "required"),
			BlockLocalNetwork: settings.String(eff["exit.local_network"].Value) == "block",
			Excluded:          settings.Strings(eff["routes.excluded"].Value)}
	}
	return f
}

// dnsCurrent reads dns.json of the current generation, or nil.
func (a *Agent) dnsCurrent() *zone.File {
	b, err := a.gens.Read(zone.FileName)
	if err != nil {
		return nil
	}
	f, err := zone.Parse(b)
	if err != nil {
		a.log.Warn("dns.json", "error", err)
		return nil
	}
	return f
}

// reloadNebula tells Nebula to read the current generation. When Nebula does not answer (it does not run, or its
// control socket does not listen yet), the reload stays pending: a Nebula that started just before the new
// generation would else keep the older configuration (VM test resilience-single).
func (a *Agent) reloadNebula() bool {
	if err := a.nebula.Reload(); err != nil {
		a.reloadPending.Store(true)
		a.log.Info("nebula not reloaded (not running yet?); the agent tries again", "error", err)
		return false
	}
	a.reloadPending.Store(false)
	return true
}

// keepReloaded tries a pending reload of Nebula every interval until ctx ends.
func (a *Agent) keepReloaded(ctx context.Context, interval time.Duration) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
		if a.reloadPending.Load() && a.reloadNebula() {
			a.log.Info("nebula reloaded (pending reload)")
		}
	}
}
