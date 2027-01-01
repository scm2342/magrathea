// Package servernode runs a Magrathea server node from its data directory (plans/18): `magrathea server init` and
// `magrathea server run`.
//
//	<dir>/node.json             configuration of the node (IDs, listen address, endpoints, Nebula settings)
//	<dir>/keys/node.key         node key (Ed25519, PKCS#8 PEM), 0600
//	<dir>/keys/vote.key         vote key (ADR-0048; Ed25519, PKCS#8 PEM), 0600; not in nodes from before 0.14
//	<dir>/keys/ca.crt, ca.key   node CA (Nebula PEM); the key 0600, it never leaves the node (plans/02)
//	<dir>/keys/nebula.key.enc   Nebula key of the node's own Nebula (X25519), 0640, encrypted (ADR-0100; keyfiles.go)
//	<dir>/keys/credential.key.enc, credential-share.key.enc   the credential key and the share key, 0600, encrypted
//	<dir>/keys/node-cert.pb     NodeCert of the offline root (only with a root)
//	<dir>/state.db, local.db    replicated state and node-local data (plans/07)
//	<dir>/raft/                 Raft log and snapshots
//	<dir>/nebula/               generations of the node's own Nebula (lighthouse), read by `magrathea nebula`
package servernode

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	backupv1 "github.com/scm2342/magrathea/gen/magrathea/backup/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/adminsess"
	"github.com/scm2342/magrathea/internal/attest"
	"github.com/scm2342/magrathea/internal/attstmt"
	"github.com/scm2342/magrathea/internal/auditexport"
	"github.com/scm2342/magrathea/internal/cluster"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/credkey"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/raftnode"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/store"
	"github.com/scm2342/magrathea/internal/telemetry"
	"github.com/scm2342/magrathea/internal/tlspin"
	"github.com/scm2342/magrathea/internal/tracing"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/cert"
	"golang.org/x/crypto/curve25519"
	"google.golang.org/protobuf/proto"
)

// NodeConfig is the content of node.json.
type NodeConfig struct {
	NodeID       string   `json:"node_id"`
	NetworkID    string   `json:"network_id"`
	NetworkName  string   `json:"network_name"`
	Fingerprint  string   `json:"network_fingerprint"` // hex: the trust anchor (plans/16)
	Listen       string   `json:"listen"`              // API listen address, for example [::]:4242
	APIPort      uint16   `json:"api_port"`
	APIEndpoints []string `json:"api_endpoints"`  // https://host:port, for join descriptors
	NebulaSocket string   `json:"nebula_socket"`  // control socket of the node's own Nebula
	NebulaGroup  string   `json:"nebula_group"`   // group of the control socket; empty: only the owner
	TunDev       string   `json:"tun_dev"`        // TUN device of the node's own Nebula
	LogLevel     string   `json:"nebula_logging"` // logging.level of the node's own Nebula
	// Join: the node joined a cluster (server join, plans/23); Raft starts without state, the leader sends it.
	Join bool `json:"join,omitempty"`
	// VoterUnreachableLimit: the automatic voter management recommends a promotion when a voter is unreachable
	// for longer (question 98; Go duration, default 24h).
	VoterUnreachableLimit string `json:"voter_unreachable_limit,omitempty"`
	// IPLeaseSize: the addresses of the IP pool lease of the node (plans/07; default 64, at most 256).
	IPLeaseSize int `json:"ip_lease_size,omitempty"`
}

// InitOptions are the inputs of `server init`.
type InitOptions struct {
	Dir     string
	Network server.NetworkParams
	NodeConfig
	Logger *slog.Logger
	// RaftSegmentSize is for tests only (RunOptions.RaftSegmentSize): init makes the first segment of the log.
	RaftSegmentSize int
}

// InitResult is the output of `server init`.
type InitResult struct {
	JoinText string // MGJ1 text of the owner invitation (also in <dir>/owner.mgjoin)
	JoinFile string
	Network  *server.Network
}

func (o *InitOptions) defaults() {
	if o.Listen == "" {
		o.Listen = fmt.Sprintf("[::]:%d", server.DefaultAPIPort)
	}
	if o.APIPort == 0 {
		o.APIPort = server.DefaultAPIPort
	}
	if o.NebulaSocket == "" {
		o.NebulaSocket = defaultNebulaSocket
	}
	if o.TunDev == "" {
		o.TunDev = defaultTunDev
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
}

// Init makes a new network with this node as the only voter.
func Init(ctx context.Context, o InitOptions) (*InitResult, error) {
	o.defaults()
	if _, err := os.Stat(filepath.Join(o.Dir, "node.json")); err == nil {
		return nil, fmt.Errorf("servernode: %s already has a node", o.Dir)
	}
	for _, d := range []string{"", "keys", "nebula"} {
		if err := os.MkdirAll(filepath.Join(o.Dir, d), 0o750); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(filepath.Join(o.Dir, "keys"), 0o750); err != nil {
		return nil, err
	}
	if o.Network.APIEndpoints == nil {
		o.Network.APIEndpoints = o.APIEndpoints // manifest version 1 has them (plans/23)
	}
	n, err := server.NewNetwork(o.Network)
	if err != nil {
		return nil, err
	}
	o.NodeID, o.NetworkID, o.NetworkName = n.NodeID, n.NetworkID, o.Network.Name
	o.Fingerprint = hex.EncodeToString(n.Fingerprint)
	if err := writeKeys(o.Dir, n); err != nil {
		return nil, err
	}
	nb, err := json.MarshalIndent(o.NodeConfig, "", "  ")
	if err != nil {
		return nil, err
	}

	var nw *network
	if o.RaftSegmentSize > 0 {
		nw = &network{segmentSize: o.RaftSegmentSize}
	}
	rt, err := open(ctx, o.Dir, o.NodeConfig, true, o.Logger, nil, nw)
	if err != nil {
		return nil, err
	}
	defer rt.close()
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := rt.raft.WaitLeader(wctx); err != nil {
		return nil, err
	}
	res, err := rt.raft.Apply(ctx, n.InitEntry)
	if err != nil {
		return nil, err
	}
	if res.Rejected() {
		return nil, fmt.Errorf("servernode: InitNetwork rejected: %s", res.Reason)
	}
	if err := rt.refreshNebula(ctx, true); err != nil {
		return nil, err
	}
	// node.json last: its presence means a complete node.
	if err := generation.WriteFileAtomic(filepath.Join(o.Dir, "node.json"), nb, 0o640); err != nil {
		return nil, err
	}

	sd, err := joindesc.Make(joindesc.Params{NetworkName: o.Network.Name, Fingerprint: n.Fingerprint,
		Endpoints: o.APIEndpoints, Pins: [][]byte{n.TLSPin}, Token: n.OwnerToken,
		Expires: n.OwnerTokenExpires, IssuerNodeID: n.NodeID},
		signer.NodeSigner(n.NodeKey), n.NodeCert)
	if err != nil {
		return nil, err
	}
	text, err := joindesc.EncodeText(sd)
	if err != nil {
		return nil, err
	}
	file := filepath.Join(o.Dir, "owner.mgjoin")
	if err := generation.WriteFileAtomic(file, []byte(text+"\n"), 0o600); err != nil {
		return nil, err
	}
	return &InitResult{JoinText: text, JoinFile: file, Network: n}, nil
}

func writeKeys(dir string, n *server.Network) error {
	der, err := x509.MarshalPKCS8PrivateKey(n.NodeKey)
	if err != nil {
		return err
	}
	voteDER, err := x509.MarshalPKCS8PrivateKey(n.VoteKey)
	if err != nil {
		return err
	}
	caCert, caKey, err := n.CA.MarshalPEM()
	if err != nil {
		return err
	}
	_, nebPriv, err := pki.NewNebulaKey()
	if err != nil {
		return err
	}
	_, credPriv, err := credential.GenerateKey()
	if err != nil {
		return err
	}
	files := []struct {
		name    string
		content []byte
		mode    os.FileMode
	}{
		{"node.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600},
		{"vote.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: voteDER}), 0o600},
		{"ca.crt", caCert, 0o640},
		{"ca.key", caKey, 0o600},
		{"nebula.key", pki.MarshalNebulaPrivateKeyPEM(nebPriv), 0o640},
		// The credential key (plans/07): this node is a credential node (a voter, question 41).
		{"credential.key", pem.EncodeToMemory(&pem.Block{Type: "MAGRATHEA CREDENTIAL KEY", Bytes: credPriv[:]}), 0o600},
	}
	if n.NodeCert != nil {
		b, err := proto.Marshal(n.NodeCert)
		if err != nil {
			return err
		}
		files = append(files, struct {
			name    string
			content []byte
			mode    os.FileMode
		}{"node-cert.pb", b, 0o640})
	}
	for _, f := range files {
		if err := generation.WriteFileAtomic(filepath.Join(dir, "keys", f.name), f.content, f.mode); err != nil {
			return err
		}
	}
	return nil
}

// runtime is an open node.
type runtime struct {
	// The share key of the node (keys/credential-share.key; plans/23): for the credential key from a share.
	sharePub, sharePriv *[32]byte
	dir                 string
	cfg                 NodeConfig
	log                 *slog.Logger
	srv                 *server.Server
	raft                *raftnode.Node
	keys                signer.Keys   // the keys of the node (ADR-0049)
	fingerprint         []byte        // the network fingerprint (the freshness statements)
	attest              *attest.Store // the attestations of the checkpoints (ADR-0042)
	gens                generation.Store
	nebPub              []byte
	closers             []func() error
	// The members of Raft (plans/23): since when a node is a non-voter, and whether the leader reaches a node.
	nonvoterSince map[string]time.Time
	reachable     func(nodeID string) bool
	export        *tracing.Export // the OTLP export (plans/12)
	// The export of the audit events of this node (F22): syslog (a flag of the node) and the OTLP endpoint.
	auditSyslog *auditexport.Syslog
	auditOTLP   *auditexport.OTLP
	// The rotation of the node keys (F11c): the time of the last refused proposal, and the start again.
	keysProposedAt time.Time
	restart        func()
	// The rotation of the CA of this node (ADR-0047): the time of the last proposal, and the test options.
	caProposedAt time.Time
	caOpts       caOptions
	freshAt      atomic.Int64 // Unix ms: the state was confirmed current (plans/08 G3); also in <dir>/fresh-at
	// The overlay DNS on the host of the node (plan 26, question 118): dns.json in the generation of its Nebula
	// (magrathea nebula sets the link DNS), and the stub resolver.
	noDNS bool
	dnsCh chan struct{}
	// The WireGuard bridges of the node (plan 58 §9; wgbridge.go).
	bridges nodeBridges
	// The key files of the server process (ADR-0100), and the plain key files of nebula-key that wait for a
	// generation with the encrypted paths (the migration).
	files        *keyFiles
	pendingPlain []string
	// plainWaiting: pendingPlain is not empty (for the report of the key protection from other goroutines; S-581).
	plainWaiting atomic.Bool
	// reportNow asks the version report loop for a report at once (the key protection changed).
	reportNow chan struct{}
}

// setPendingPlain sets the plain key files that wait for the Nebula of the node.
func (rt *runtime) setPendingPlain(p []string) {
	rt.pendingPlain = p
	if rt.plainWaiting.Swap(len(p) > 0) && len(p) == 0 && rt.reportNow != nil {
		select { // the report gives the real key protection now, not after up to 5 minutes
		case rt.reportNow <- struct{}{}:
		default:
		}
	}
}

// ownProtection is the key protection of the server process: none while plain key files wait for the Nebula of the
// node (SR-2026-12-26b, S-581), else the protection of its wrapping keys.
func (rt *runtime) ownProtection() string {
	if rt.plainWaiting.Load() {
		return signer.ProtectionNone
	}
	return rt.files.protection
}

func (rt *runtime) close() {
	for i := len(rt.closers) - 1; i >= 0; i-- {
		if err := rt.closers[i](); err != nil {
			rt.log.Warn("close", "error", err)
		}
	}
}

// LoadConfig reads node.json.
func LoadConfig(dir string) (NodeConfig, error) {
	var c NodeConfig
	b, err := os.ReadFile(filepath.Join(dir, "node.json"))
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

// testLimits are the rate limits of RunOptions.Limits (tests only; nil: the defaults).
func (nw *network) testLimits() *server.Limits {
	if nw == nil {
		return nil
	}
	return nw.limits
}

// network is the cluster network of a running node (plans/23); nil: Raft in memory (server init).
type network struct {
	trans   raft.Transport
	forward func(ctx context.Context, leader string, entry []byte) (fsm.Result, error)
	cert    tls.Certificate // the node certificate for the connections to the other nodes (ADR-0042: attestations)

	checkpointEvery uint64             // RunOptions.CheckpointEvery
	tune            func(*raft.Config) // RunOptions.RaftTune
	segmentSize     int                // RunOptions.RaftSegmentSize
	caOverlap       time.Duration      // RunOptions.CAOverlap
	limits          *server.Limits     // RunOptions.Limits
	guarded         bool               // the keys are in the signer process (its guard checks the entitlements)
	oidcPublicOnly  bool               // RunOptions.OidcPublicOnly
	backupSpool     string             // RunOptions.BackupSpool
	keys            signer.Keys        // the keys of the node, opened by RunWith
	wrap            *WrapKeys          // RunOptions.WrapKeys
}

func (nw *network) wrapKeys() *WrapKeys {
	if nw == nil {
		return nil
	}
	return nw.wrap
}

func (nw *network) overlap() time.Duration {
	if nw == nil {
		return 0
	}
	return nw.caOverlap
}

func open(ctx context.Context, dir string, cfg NodeConfig, bootstrap bool, log *slog.Logger, reg prometheus.Registerer,
	nw *network) (*runtime, error) {
	rt := &runtime{dir: dir, cfg: cfg, log: log, gens: generation.Store{Base: filepath.Join(dir, "nebula")},
		reportNow: make(chan struct{}, 1)}
	ok := false
	defer func() {
		if !ok {
			rt.close()
		}
	}()
	// The keys of the node (internal/signer, ADR-0049): the node key, the vote key (a node from before release 0.14
	// has none: its node key votes), the CAs and the files of the rotations.
	var err error
	if nw != nil && nw.keys != nil {
		rt.keys = nw.keys
	} else if rt.keys, err = signer.NewLocal(signer.Plain(filepath.Join(dir, "keys")), time.Now()); err != nil {
		return nil, err
	}
	ca, err := rt.keys.CurrentCA()
	if err != nil {
		return nil, err
	}
	// ADR-0100: the key files of the server process, encrypted before the first use of a key.
	if rt.files, err = newKeyFiles(filepath.Join(dir, "keys"), nw.wrapKeys()); err != nil {
		return nil, err
	}
	pending, migrated, err := rt.files.migrate()
	if err != nil {
		return nil, err
	}
	rt.setPendingPlain(pending)
	if len(migrated) > 0 {
		log.Info("key files encrypted with the wrapping keys", "files", strings.Join(migrated, " "))
	}
	if !rt.files.sealed() && nw != nil {
		log.Warn("the key files of the server process are plain files (no wrapping key, -allow-plain-keys): root and " +
			"a copy of the disk have the credential key and the Nebula key of the node")
	}
	nebKey, err := rt.files.read(nebulaKeyFile)
	if err != nil {
		return nil, err
	}
	if nebKey == nil {
		return nil, fmt.Errorf("servernode: keys/%s: %w", nebulaKeyFile, os.ErrNotExist)
	}
	priv, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(nebKey)
	if err != nil || curve != cert.Curve_CURVE25519 {
		return nil, fmt.Errorf("servernode: keys/nebula.key: %v", err)
	}
	if rt.nebPub, err = x25519Public(priv); err != nil {
		return nil, err
	}
	credPub, credPriv, err := readKey(rt.files, credentialKeyFile, "MAGRATHEA CREDENTIAL KEY")
	if err != nil {
		return nil, err
	}
	if rt.sharePub, rt.sharePriv, err = readKey(rt.files, shareKeyFile, "MAGRATHEA CREDENTIAL SHARE KEY"); err != nil {
		return nil, err
	}
	if rt.sharePriv == nil { // the first node, or a node before 0.6: a share key for later credential keys
		pub, priv, err := credential.GenerateKey()
		if err != nil {
			return nil, err
		}
		if err := rt.files.write(shareKeyFile, pem.EncodeToMemory(
			&pem.Block{Type: "MAGRATHEA CREDENTIAL SHARE KEY", Bytes: priv[:]})); err != nil {
			return nil, err
		}
		rt.sharePub, rt.sharePriv = pub, priv
	}
	nodeCert, err := ReadNodeCert(dir)
	if err != nil {
		return nil, err
	}
	fp, err := hex.DecodeString(cfg.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("servernode: network fingerprint: %w", err)
	}
	state, err := store.Open(ctx, filepath.Join(dir, "state.db"), store.KindState)
	if err != nil {
		return nil, err
	}
	rt.closers = append(rt.closers, state.Close)
	local, err := store.Open(ctx, filepath.Join(dir, "local.db"), store.KindLocal)
	if err != nil {
		return nil, err
	}
	rt.closers = append(rt.closers, local.Close)
	fc := fsm.Config{NetworkFingerprint: fp}
	if nw != nil {
		fc.CheckpointEvery = nw.checkpointEvery
	}
	f, err := fsm.New(state, fc)
	if err != nil {
		return nil, err
	}
	rt.attest = attest.NewStore(rt.keys.Node(), fp, cfg.NodeID)
	rt.fingerprint = fp
	rc := raftnode.Config{NodeID: cfg.NodeID, DataDir: dir, FSM: f, DB: state, Bootstrap: bootstrap, Join: cfg.Join,
		LogOutput: os.Stderr, OnCheckpoint: func(index uint64, h [32]byte) {
			if err := rt.attest.Record(index, h); err != nil {
				log.Error("attestation of a checkpoint", "index", index, "error", err)
			}
		}}
	if nw != nil {
		rc.Transport, rc.Forward = nw.trans, nw.forward
		rc.CheckSnapshot = checkSnapshot(fp, cfg.NodeID, state, rt.attest, nw.cert, cfg.APIPort)
		rc.Tune = nw.tune
		rc.SegmentSize = nw.segmentSize
	}
	rt.raft, err = raftnode.Open(ctx, rc)
	if err != nil {
		return nil, err
	}
	rt.closers = append(rt.closers, rt.raft.Close)
	rt.srv, err = server.New(server.Config{NodeID: cfg.NodeID, NodeSigner: rt.keys.Node(), VoteSigner: rt.keys.Vote(), AttestK8s: rt.keys.AttestK8s, ServiceIDKey: rt.keys.SignServiceIDKey, NebulaPub: rt.nebPub, CA: ca, State: state, Local: local,
		Raft: rt.raft, APIPort: cfg.APIPort, Logger: log, APIEndpoints: cfg.APIEndpoints, NodeCert: nodeCert, CAOverlap: nw.overlap(),
		CredentialPub: credPub, CredentialPriv: credPriv, Registry: reg, Limits: nw.testLimits(), Guarded: nw != nil && nw.guarded,
		OidcPublicOnly: nw != nil && nw.oidcPublicOnly,
		BackupSpool:    nw.spool(),
		// S-430: the state of the bridges of this node in its metrics.
		BridgeStatusDir: cmp.Or(rt.bridges.statusDir, wgbridge.ServerStatusDir),
		SignerState:     signerState(rt.keys),
		KeyProtection:   keyProtection(rt.keys, rt.ownProtection),
		Fresh:           func() time.Time { return time.UnixMilli(rt.freshAt.Load()) },
		Recheck: func() bool {
			if !rt.raft.CheckFresh() {
				return false
			}
			rt.freshAt.Store(time.Now().UnixMilli())
			return true
		}})
	if err != nil {
		return nil, err
	}
	// Plan 65 §3.6: the deletion of the identified values of the reports before the node answers (a restart, a
	// restore).
	if err := rt.srv.PruneReports(ctx); err != nil {
		return nil, fmt.Errorf("servernode: the deletion of the reports: %w", err)
	}
	// Only for the VM tests: a short refresh interval of the OIDC refresher (MAGRATHEA_OIDC_REFRESH_INTERVAL).
	if d, err := time.ParseDuration(os.Getenv("MAGRATHEA_OIDC_REFRESH_INTERVAL")); err == nil && d >= time.Second {
		rt.srv.SetRefreshInterval(d)
	}
	if reg != nil {
		if err := reg.Register(rt.raft.Collector()); err != nil {
			return nil, err
		}
		if err := reg.Register(&diskCollector{dir: dir, log: log}); err != nil {
			return nil, err
		}
		if err := reg.Register(&certCollector{read: func() ([]byte, error) { return rt.gens.Read("host.crt") }, now: time.Now}); err != nil {
			return nil, err
		}
	}
	ok = true
	return rt, nil
}

// refreshNebula writes a new generation for the node's own Nebula when its configuration changed or its
// certificate needs a renewal (after 1/4 of the lifetime), then reloads Nebula. force writes a generation also
// without a change.
func (rt *runtime) refreshNebula(ctx context.Context, force bool) error {
	b, err := rt.srv.NodeConfig(ctx)
	if err != nil {
		return err
	}
	groups, err := rt.srv.NodeGroups(ctx)
	if err != nil {
		return err
	}
	unsafe, err := rt.srv.NodeUnsafeNetworks(ctx)
	if err != nil {
		return err
	}
	certPEM, err := rt.gens.Read("host.crt")
	renew := err != nil
	if err == nil {
		c, _, perr := cert.UnmarshalCertificateFromPEM(certPEM)
		// A change of the groups of the node (plan 26): a new certificate at once.
		// A change of its routes or exit node (plan 27): the unsafe networks of the certificate.
		renew = perr != nil || pki.RenewalDue(c, time.Now(), 0.25) || !slices.Equal(sortedCopy(c.Groups()), groups) ||
			!slices.Equal(statemodel.SortPrefixes(c.UnsafeNetworks()), unsafe)
	}
	oldHash, _ := rt.gens.Read("bundle.hash")
	changed := hex.EncodeToString(b.GetConfigHash()) != string(oldHash)
	// ADR-0100: a configuration that names another path of the Nebula key (the migration to nebula.key.enc) gets a
	// new generation; the key path is not in the hash of the bundle.
	if cur, err := rt.gens.Read("nebula.yml"); err == nil && generation.KeyPath(cur) != rt.files.nebulaKeyPath() {
		force = true
	}
	// The WireGuard bridges of the node (plan 58 §9): a new certificate of an identity needs a new generation.
	bridgesChanged, err := rt.bridgeStep(ctx, b)
	if err != nil {
		rt.log.Warn("the WireGuard bridges of this node", "error", err)
	}
	if !force && !renew && !changed && !bridgesChanged {
		if len(rt.pendingPlain) > 0 { // a reload that failed before: try again
			rt.nebulaLoaded(nebulactl.New(rt.cfg.NebulaSocket, 5*time.Second).Reload())
		}
		return nil
	}
	if renew {
		if certPEM, err = rt.srv.NodeCertificate(ctx, rt.nebPub); err != nil {
			return err
		}
	}
	yml, err := generation.Complete(b.GetNebulaConfig(), generation.Local{
		CA: rt.gens.CurrentPath("ca.crt"), Cert: rt.gens.CurrentPath("host.crt"),
		Key: rt.files.nebulaKeyPath(), ControlSocket: rt.cfg.NebulaSocket,
		ControlGroup: rt.cfg.NebulaGroup, TunDev: rt.cfg.TunDev, LogLevel: rt.cfg.LogLevel})
	if err != nil {
		return err
	}
	files := map[string][]byte{"nebula.yml": yml, "host.crt": certPEM, "ca.crt": b.GetCaBundle(),
		"bundle.hash":    []byte(hex.EncodeToString(b.GetConfigHash())),
		zone.FileName:    nodeDNSFile(b, certPEM, rt.cfg.TunDev, rt.noDNS).Marshal(),
		gateway.FileName: nodeRoutingFile(b, certPEM, rt.cfg.TunDev).Marshal()}
	maps.Copy(files, rt.bridgeFiles(b))
	n, err := rt.gens.Write(files)
	if err != nil {
		return err
	}
	if rt.dnsCh != nil {
		select {
		case rt.dnsCh <- struct{}{}:
		default:
		}
	}
	rt.log.Info("node nebula generation written", "generation", n, "renewed_cert", renew, "config_changed", changed)
	cl := nebulactl.New(rt.cfg.NebulaSocket, 5*time.Second)
	err = cl.Reload()
	if err != nil {
		rt.log.Info("node nebula not reloaded (not running?)", "error", err)
	}
	rt.nebulaLoaded(err)
	return nil
}

// nebulaLoaded removes the plain key files of nebula-key after the migration (ADR-0100) when the Nebula of the node
// has the current generation with the encrypted paths: the reload had no error (reloadErr), or no Nebula answers (it
// reads the current generation at its start). A Nebula that refused the reload (for example a unit without the
// credential nebula-key) keeps them; the next round tries again.
func (rt *runtime) nebulaLoaded(reloadErr error) {
	if len(rt.pendingPlain) == 0 {
		return
	}
	if cur, err := rt.gens.Read("nebula.yml"); err != nil || generation.KeyPath(cur) != rt.files.nebulaKeyPath() {
		return
	}
	if errors.Is(reloadErr, nebulactl.ErrCommand) {
		rt.log.Warn("the Nebula of the node refused the configuration with the encrypted key; the plain key files "+
			"stay until it loads it (does its unit load the credential nebula-key?)", "error", reloadErr)
		return
	}
	for _, name := range rt.pendingPlain {
		if err := rt.files.removePlain(name); err != nil {
			rt.log.Error("remove a plain key file", "file", name, "error", err)
			return
		}
	}
	rt.log.Info("plain key files removed: the Nebula of the node has the encrypted key", "files",
		strings.Join(rt.pendingPlain, " "))
	rt.setPendingPlain(nil)
}

// nodeDNSFile is the dns.json of the node's own Nebula (plan 26, question 118): the zone view of the node, served by
// its stub resolver on its overlay addresses (mode split, as on a device without settings; plans/21).
func nodeDNSFile(b *apiv1.ConfigBundle, certPEM []byte, tunDev string, off bool) *zone.File {
	v := b.GetDns()
	switch {
	case off:
		return &zone.File{Mode: zone.ModeOff, Reason: "turned off on this node (magrathea server run -dns=false)"}
	case v.GetZone() == "":
		return &zone.File{Mode: zone.ModeOff, Reason: "no zone view"}
	}
	f := &zone.File{Mode: zone.ModeSplit, Zone: v.GetZone(), Dev: tunDev}
	if c, _, err := cert.UnmarshalCertificateFromPEM(certPEM); err == nil {
		for _, n := range c.Networks() {
			f.Addresses = append(f.Addresses, n.Addr().String())
			f.Networks = append(f.Networks, n.Masked().String()) // S-265: the stub answers only these
		}
	}
	if len(f.Addresses) == 0 {
		return &zone.File{Mode: zone.ModeOff, Reason: "no overlay address in the node certificate"}
	}
	for _, r := range v.GetRecords() {
		rec := zone.Record{Name: r.GetName(), Type: r.GetType(), Value: r.GetValue(), TTL: r.GetTtlS()}
		// S-457: zone.Parse refuses the whole file for one bad record; leave out only this record.
		if zone.CheckRecord(f.Zone, rec) == nil {
			f.Records = append(f.Records, rec)
		}
	}
	return f
}

// nodeRoutingFile is the routing.json of the node's own Nebula (plan 27): its routes as a gateway and its exit node,
// as on a device (plans/24); a node uses no exit node itself (no full tunnel).
func nodeRoutingFile(b *apiv1.ConfigBundle, certPEM []byte, tunDev string) *gateway.File {
	f := &gateway.File{Dev: tunDev, Exit: b.GetExitNode()}
	if c, _, err := cert.UnmarshalCertificateFromPEM(certPEM); err == nil {
		for _, n := range c.Networks() {
			f.Overlay = append(f.Overlay, n.Masked().String())
		}
	}
	f.WireGuard = b.GetWireguardRanges() // plan 58 §3
	for _, r := range b.GetGatewayRoutes() {
		f.Routes = append(f.Routes, gateway.Route{Name: r.GetName(), CIDRs: r.GetCidrs(), Routed: r.GetRouted(),
			SiteConnections: r.GetSiteConnections()})
	}
	return f
}

// dnsCurrent reads the dns.json of the current generation (nil: none).
func (rt *runtime) dnsCurrent() *zone.File {
	b, err := rt.gens.Read(zone.FileName)
	if err != nil {
		return nil
	}
	f, err := zone.Parse(b)
	if err != nil {
		rt.log.Warn("dns.json", "error", err)
		return nil
	}
	return f
}

// Run serves the API of the node until ctx ends or the state machine stops.
func Run(ctx context.Context, dir string, log *slog.Logger) error {
	return RunWith(ctx, dir, RunOptions{Logger: log})
}

// RunOptions are the options of `server run`.
type RunOptions struct {
	Logger *slog.Logger
	// MetricsListen is the address of /metrics, /healthz and /readyz (plans/12); empty: none.
	MetricsListen string
	// MetricsToken: /metrics needs "Authorization: Bearer <token>" (empty: no token).
	MetricsToken string
	// OnLeader, if set, is called once when this node is the Raft leader, its API listens and the state has its
	// version report (tests: a node can accept changes only after its election, which can take some seconds on a
	// slow disk, and the feature gate needs the report).
	OnLeader func()
	// NoDNS: no overlay DNS on the host of the node (plan 26); DNSPort: the port of its stub resolver (0: 53).
	NoDNS   bool
	DNSPort int
	// SignerSocket: the socket of `magrathea signer` (ADR-0049), which has the keys; empty: the key files of the
	// node.
	SignerSocket string
	// AuditSyslog: the syslog target of the audit events of this node (internal/auditexport: tls://host:port, or
	// tcp://, udp:// to the loopback, unix://path); empty: none.
	AuditSyslog string
	// BackupSpool is the spool folder of the automatic backups (plan 44 §3.6); empty: none.
	BackupSpool string
	// OidcPublicOnly: the node connects to an IdP only at a public address (S-20): not to the loopback, a private,
	// link-local, shared (100.64.0.0/10) or unspecified address, and not through a proxy.
	OidcPublicOnly bool
	// CheckpointEvery and RaftTune are for tests only: the distance of the checkpoints of the state (ADR-0042; all
	// nodes of a cluster need the same value; 0: 1024) and a change of the Raft configuration.
	CheckpointEvery uint64
	RaftTune        func(*raft.Config)
	// RaftSegmentSize is for tests only: the size of the segments of the Raft log (raftnode.Config.SegmentSize).
	RaftSegmentSize int
	// Limits is for tests only: the rate limits of the API (nil: server.DefaultLimits).
	Limits *server.Limits
	// CARotateBefore, CALifetime and CAOverlap are for tests only: the rotation of the CA of the node (ADR-0047)
	// before the end of its newest CA (0: 180 days), the lifetime of a new CA (0: 2 years) and L (0: the largest
	// lifetime of a certificate).
	CARotateBefore, CALifetime, CAOverlap time.Duration
	// GuardEvery is the interval of the guard against old voters while the node runs (ADR-0063; 0: 5 minutes; tests).
	GuardEvery time.Duration
	// WrapKeys are the wrapping keys of the key files of the server process (ADR-0100); nil: plain key files (the
	// command refuses this without -allow-plain-keys).
	WrapKeys *WrapKeys
}

// logRingSize: the recent log records that a node keeps in memory (plans/12).
const logRingSize = 5000

// spanRingSize: the recent spans that a node keeps in memory (plans/12).
const spanRingSize = 2000

// RunWith runs the node until ctx ends.
func RunWith(ctx context.Context, dir string, o RunOptions) error {
	// OnLeader once, also after a start again with new keys (F11c).
	if f := o.OnLeader; f != nil {
		var once sync.Once
		o.OnLeader = func() { once.Do(f) }
	}
	for {
		err := runOnce(ctx, dir, o)
		if !errors.Is(err, errRestart) || ctx.Err() != nil {
			return err
		}
		if o.Logger != nil {
			o.Logger.Info("the node starts again with its new keys")
		}
	}
}

func runOnce(ctx context.Context, dir string, o RunOptions) error {
	outer := ctx // the requests end with a stop, not with a start again (they finish within the shutdown)
	ctx, restart := context.WithCancelCause(ctx)
	defer restart(nil)
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	cfg, err := LoadConfig(dir)
	if err != nil {
		return err
	}
	// ADR-0063: an old voter does not start until `magrathea server rejoin`; before Raft starts, the node asks the
	// other nodes for a newer manifest.
	if r := staleMarker(dir); r != "" {
		return fmt.Errorf("%w (%s)", ErrStaleVoter, r)
	}
	if err := guardStart(ctx, dir, cfg, o.Logger); err != nil {
		return err
	}
	// The telemetry of plans/12: the ring buffers of the recent logs and spans (`magrathea monitor`), the spans,
	// and the OTLP export (a network setting; the logs go to it too).
	ring, spans := telemetry.NewRing(logRingSize), tracing.NewSpanRing(spanRingSize)
	tp := tracing.NewTracerProvider("magrathea-server", cfg.NodeID, server.Version, spans)
	defer func() { _ = tp.Shutdown(context.Background()) }()
	export := tracing.NewExport(tp, "magrathea-server", cfg.NodeID, o.Logger)
	defer func() { _ = export.Set(context.Background(), "") }()
	log := slog.New(ring.Handler(export.Handler(o.Logger.Handler())))
	reg := telemetry.NewRegistry()
	// The cluster network (plans/23): one TLS port for the API, Raft and the forwarding of writes, split by ALPN.
	// The keys (ADR-0049): the signer process, or the key files of the node.
	var keys signer.Keys
	if o.SignerSocket != "" {
		keys, err = signer.Dial(ctx, o.SignerSocket)
	} else {
		keys, err = signer.NewLocal(signer.Plain(filepath.Join(dir, "keys")), time.Now())
	}
	if err != nil {
		return fmt.Errorf("servernode: the keys: %w", err)
	}
	// The TLS identity (ADR-0048): short-lived TLS keys for the clients that check the chain; the self-signed
	// certificate of the node key for older clients and as the client certificate between the nodes.
	// The TLS handshakes of the old clients and between the nodes: only TLS 1.3 CertificateVerify (ADR-0049).
	identity := &tlspin.Identity{Keys: keys.CertKeys(), Name: cfg.NodeID}
	cert, err := identity.Legacy()
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	peers := &nodePeers{apiPort: cfg.APIPort, dir: dir}
	mux := cluster.Listen(l, identity.ServerConfig(), peers, log)
	defer mux.Close()
	dialer := &cluster.Dialer{Cert: cert, Peers: peers}
	trans := raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{Stream: mux.StreamLayer(dialer), MaxPool: 3,
		Timeout: 10 * time.Second, ServerAddressProvider: cluster.IDProvider{}})
	rt, err := open(ctx, dir, cfg, false, log, reg, &network{trans: trans, cert: cert, keys: keys, checkpointEvery: o.CheckpointEvery, tune: o.RaftTune, segmentSize: o.RaftSegmentSize, caOverlap: o.CAOverlap, limits: o.Limits, guarded: o.SignerSocket != "", oidcPublicOnly: o.OidcPublicOnly, backupSpool: o.BackupSpool, wrap: o.WrapKeys,
		forward: func(ctx context.Context, leader string, entry []byte) (fsm.Result, error) {
			r, err := dialer.Forward(ctx, leader, entry)
			if err == nil && r.Error != "" {
				err = fmt.Errorf("servernode: leader %s: %s", leader, r.Error)
			}
			return fsm.Result{Index: r.Index, Skipped: r.Skipped, Reason: r.Reason}, err
		}})
	if err != nil {
		return err
	}
	rt.srv.SetTelemetry(reg, ring, spans, tp)
	mux.SetOverlay(rt.srv.InOverlay)
	// Plan 69 §3.6: the node reports the weaker protection of the signer and of the server process; the log says which.
	if c, ok := keys.(*signer.Client); ok {
		if p, err := c.KeyProtection(ctx); err == nil && p != rt.files.protection {
			log.Info("key protection of the node", "signer", p, "server_process", rt.files.protection,
				"reported", weakerProtection(p, rt.files.protection))
		}
	}
	rt.export = export
	rt.caOpts = caOptions{rotateBefore: o.CARotateBefore, lifetime: o.CALifetime}
	rt.restart = func() { restart(errRestart) }
	defer rt.close()
	if o.AuditSyslog != "" {
		host, _ := os.Hostname()
		if rt.auditSyslog, err = auditexport.NewSyslog(o.AuditSyslog, host); err != nil {
			return err
		}
		defer rt.auditSyslog.Close()
	}
	defer func() {
		if rt.auditOTLP != nil {
			_ = rt.auditOTLP.Close()
		}
	}()
	rt.noDNS, rt.dnsCh = o.NoDNS, make(chan struct{}, 1)
	// The stub resolver of the overlay zone (plan 26, as the agent: plans/21): it binds the overlay addresses when
	// Nebula made the interface, and tries again every 10 s.
	if !o.NoDNS {
		port := o.DNSPort
		if port == 0 {
			port = 53
		}
		stub := zone.NewStub()
		go stub.Run(ctx, rt.dnsCurrent, port, 10*time.Second, rt.dnsCh, func(err error) {
			log.Warn("dns stub resolver (it tries again every 10 s)", "error", err)
		}, func(listen []string) {
			log.Info("dns stub resolver", "listen", listen)
		})
	}
	peers.setDB(rt.srv.StateDB())
	rt.reachable = func(id string) bool {
		// Each address has its own dial limit (3 s): the overlay address can fail before the public endpoint.
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		c, err := dialer.Dial(dctx, id, cluster.ALPNForward)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	// The background work stops before rt.close closes the databases.
	bctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	wg.Go(func() { rt.srv.ReplicateLogs(bctx) })
	wg.Go(func() { rt.srv.RunEntitlements(bctx) }) // ADR-0052: this node signs the entitlements as a voter
	if o.MetricsListen != "" {
		wg.Go(func() {
			if err := telemetry.Serve(bctx, o.MetricsListen, telemetry.Handler(reg, rt.srv.Ready, o.MetricsToken), log); err != nil {
				log.Error("metrics endpoint", "error", err)
			}
		})
	}
	// The other nodes ask for the attestations of the checkpoints of this node (ADR-0042).
	wg.Go(func() { mux.ServeAttest(bctx, rt.attest.Get) })
	// The freshness statements of the manifest (ADR-0043): each hour with the signatures of the other voters.
	fresh := &freshness.Keeper{Signer: rt.keys.Node(), Fingerprint: rt.fingerprint, NodeID: cfg.NodeID,
		Manifest: func() *signv1.Manifest {
			m, err := rt.srv.CurrentManifest(bctx)
			if err != nil {
				return nil
			}
			return m
		},
		Ask: dialer.Freshness, Now: time.Now, Log: log}
	rt.srv.SetFreshness(fresh.Get)
	// The backups of the state (ADR-0046).
	rt.srv.SetBackup(func(ctx context.Context) (*backupv1.Backup, error) { return rt.makeBackup(ctx, dialer) })
	wg.Go(func() { mux.ServeFresh(bctx, fresh.AnswerRaw) })
	wg.Go(func() { fresh.Run(bctx) })
	// The statements of the credential key (ADR-0078, S-157): the voters sign the key of their state.
	credStmt := &credkey.Keeper{Signer: rt.keys.Node(), Fingerprint: rt.fingerprint, NodeID: cfg.NodeID,
		Manifest: fresh.Manifest, Key: rt.srv.StateCredentialKey, Ask: dialer.CredentialKey, Now: time.Now, Log: log}
	rt.srv.SetCredentialStatement(credStmt.Get)
	wg.Go(func() {
		mux.ServeCredentialKey(bctx, func(body []byte) []byte { return credStmt.AnswerRaw(bctx, body) })
	})
	wg.Go(func() { credStmt.Run(bctx) })
	// The statements of the attachments (plan 60 §3.4): the voters sign the set of the versions of their state.
	attStmt := &attstmt.Keeper{Signer: rt.keys.Node(), Fingerprint: rt.fingerprint, NodeID: cfg.NodeID,
		Manifest: fresh.Manifest, Hashes: rt.srv.StateAttachmentHashes, Ask: dialer.Attachments, Now: time.Now, Log: log}
	rt.srv.SetAttachmentStatement(attStmt.Get)
	wg.Go(func() {
		mux.ServeAttachments(bctx, func(body []byte) []byte { return attStmt.AnswerRaw(bctx, body) })
	})
	wg.Go(func() { attStmt.Run(bctx) })
	// The statements of the sessions of the admins (plan 65 §5, question 561): the voters sign the open sessions of
	// their state; the agent answers in a session under a grant of the generator version 3 only with one.
	adminStmt := &adminsess.Keeper{Signer: rt.keys.Node(), Fingerprint: rt.fingerprint, NodeID: cfg.NodeID,
		Manifest: fresh.Manifest, Sessions: rt.srv.StateAdminSessions, Ask: dialer.AdminSession, Now: time.Now, Log: log}
	rt.srv.SetAdminSessionStatement(adminStmt.Ensure)
	wg.Go(func() {
		mux.ServeAdminSession(bctx, func(body []byte) []byte { return adminStmt.AnswerRaw(bctx, body) })
	})
	wg.Go(func() { adminStmt.Run(bctx) })
	// The anonymous reports of the devices (plan 65 §3.6): the other nodes send them to the leader, outside the log.
	rt.srv.SetForwardReport(dialer.ForwardReport)
	wg.Go(func() {
		mux.ServeReport(bctx, func(body []byte) bool { return rt.srv.TakeForwardedReport(bctx, body) })
	})
	// A follower forwards writes to the leader; the leader answers them (the FSM checks the signatures on each node).
	wg.Go(func() {
		mux.ServeForward(bctx, func(ctx context.Context, entry []byte) cluster.Result {
			if err := fsm.SealAhead(entry, time.Now()); err != nil {
				return cluster.Result{Error: err.Error()}
			}
			r, err := rt.raft.ApplyLocal(ctx, entry)
			out := cluster.Result{Index: r.Index, Skipped: r.Skipped, Reason: r.Reason}
			if err != nil {
				out.Error = err.Error()
			}
			return out
		})
	})
	// The requests end with ctx: a long-poll does not delay the stop. The mux did the TLS handshake (HTTP/2 by ALPN).
	hs := &http.Server{Addr: cfg.Listen, Handler: rt.srv.Handler(), TLSConfig: identity.ServerConfig(),
		ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return outer }}
	server.LimitHTTP(hs)
	errc := make(chan error, 1)
	go func() { errc <- mux.ServeHTTP(hs) }()
	reported := make(chan struct{}) // the version report is in the state: the node accepts the features
	if o.OnLeader != nil {
		wg.Go(func() {
			if rt.raft.WaitLeader(bctx) != nil {
				return
			}
			select {
			case <-reported:
				o.OnLeader()
			case <-bctx.Done():
			}
		})
	}
	// The comparison of the hostmap with the issue logs (plans/02, question 99).
	wg.Go(func() { rt.watchUnlogged(bctx) })
	// Which devices are connected (release 0.19, plan 33).
	wg.Go(func() { rt.watchPresence(bctx) })
	// The live paths (release 0.25, plan 34).
	wg.Go(func() { rt.watchPaths(bctx) })
	// The relay to the attached edges (release 0.22, plan 32 §4.3): only a credential node publishes and polls.
	wg.Go(func() { rt.srv.RunEdges(bctx) })
	// ADR-0063: each 5 minutes, a voter asks the other nodes for a newer manifest that makes it an old voter; at once
	// when a node sent a log that replaces applied entries (raftnode.ErrDiverged; S-45: only the manifest decides).
	wg.Go(func() {
		var last time.Time
		for {
			select {
			case <-bctx.Done():
				return
			case <-time.After(cmp.Or(o.GuardEvery, guardEvery)):
			case err := <-rt.raft.Diverged():
				if time.Since(last) < divergedGuardEvery {
					continue // the sender tries again with each heartbeat
				}
				log.Warn("a node sends a log that differs from the log of this node; refused, the node asks the other "+
					"nodes for a newer manifest", "error", err)
				go func() { // release 0.33 (plan 41 §2.3): a webhook event, best effort
					actx, acancel := context.WithTimeout(bctx, 10*time.Second)
					defer acancel()
					rt.srv.RecordAlert(actx, fsm.EventLogDiverged, "")
				}()
			}
			last = time.Now()
			m, err := rt.srv.CurrentManifest(bctx)
			if err != nil {
				continue
			}
			if r := staleVoter(bctx, cfg.NodeID, m, rt.fingerprint, guardPeers(m, peers.Addresses), fetchNetworkManifests); r != "" {
				log.Error("an old voter: the node stops its Raft (run magrathea server rejoin)", "reason", r)
				actx, acancel := context.WithTimeout(bctx, 5*time.Second) // a webhook event, best effort
				rt.srv.RecordAlert(actx, fsm.EventOldVoter, "")
				acancel()
				if err := markStale(dir, r); err != nil {
					log.Error("the marker of an old voter", "error", err)
				}
				restart(fmt.Errorf("%w (%s)", ErrStaleVoter, r))
				return
			}
		}
	})
	// The freshness of the state (plans/08 G3): max_replica_staleness.
	wg.Go(func() { rt.trackFreshness(bctx) })
	// The automatic voter management (questions 96, 98): the leader watches the voters.
	wg.Go(func() { rt.watchVoters(bctx) })
	// The version report for the feature gate (plans/23): after the start, until the cluster accepts it; then each
	// 5 minutes, for a change of the state of the signer (S-08; nothing is sent without a change).
	wg.Go(func() {
		done := false
		for {
			rctx, cancel := context.WithTimeout(bctx, 30*time.Second)
			err := rt.srv.ReportVersion(rctx, rt.sharePub[:])
			cancel()
			wait := 10 * time.Second
			switch {
			case err == nil && !done:
				close(reported)
				done = true
				wait = 5 * time.Minute
			case err == nil:
				wait = 5 * time.Minute
			default:
				log.Warn("version report", "error", err)
			}
			select {
			case <-bctx.Done():
				return
			case <-time.After(wait):
			case <-rt.reportNow:
			}
		}
	})
	log.Info("magrathea server running", "node", cfg.NodeID, "listen", cfg.Listen)

	ticker := time.NewTicker(10 * time.Second) // also the promotion of new nodes (plans/23)
	defer ticker.Stop()
	for {
		changed := rt.raft.Changed() // before the refresh: no change is lost
		if err := rt.refreshNebula(ctx, false); err != nil {
			log.Error("node nebula", "error", err)
		}
		rt.reconcileMembers()
		rt.credentialShares(ctx)
		rt.applyRecovery(ctx)
		rt.applyRestore(ctx)
		rt.updateExport(ctx)
		rt.exportAudit(ctx)
		if rt.raft.IsLeader() { // the staged rollout (plans/08 G7)
			rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
			if err := rt.srv.AdvanceRollout(rctx); err != nil && ctx.Err() == nil {
				log.Warn("staged rollout", "error", err)
			}
			rcancel()
			// The retention of the audit log (F22): each new freshness statement of the voters, so about each hour.
			pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
			if _, err := rt.srv.PruneAudit(pctx); err != nil && ctx.Err() == nil {
				log.Warn("audit log retention", "error", err)
			}
			pcancel()
			// The phases of the device features (question 174): each new freshness statement, so about each hour.
			fctx, fcancel := context.WithTimeout(ctx, 10*time.Second)
			if _, err := rt.srv.DeviceFeatureStep(fctx); err != nil && ctx.Err() == nil {
				log.Warn("device features", "error", err)
			}
			// The lifecycle of new devices (release 0.17): the end of auto-restricted, the pending expiry.
			if _, err := rt.srv.DeviceExpiryStep(fctx); err != nil && ctx.Err() == nil {
				log.Warn("device lifecycle", "error", err)
			}
			// The gate of the documents (release 0.35, plan 47 §4.4).
			if _, err := rt.srv.ConsentStep(fctx); err != nil && ctx.Err() == nil {
				log.Warn("documents", "error", err)
			}
			// The end of the waiting times of the backup targets (release 0.37, plan 44 §3.3).
			if _, err := rt.srv.BackupStep(fctx); err != nil && ctx.Err() == nil {
				log.Warn("backup targets", "error", err)
			}
			// The challenges of the backup keys (release 0.40, plan 47 §7.4).
			if err := rt.srv.BackupKeyChallenges(fctx); err != nil && ctx.Err() == nil {
				log.Warn("backup keys", "error", err)
			}
			fcancel()
		}
		// The refresher of the OIDC refresh tokens (release 0.21, plan 32 §2.6): one credential node, once a minute.
		xctx, xcancel := context.WithTimeout(ctx, 50*time.Second)
		if err := rt.srv.RefreshStep(xctx, rt.raft.IsLeader()); err != nil && ctx.Err() == nil {
			log.Warn("OIDC refresher", "error", err)
		}
		xcancel()
		// The sender of the webhook (release 0.33, plan 41 §2.3): one credential node, each 5 seconds.
		wctx, wcancel := context.WithTimeout(ctx, 50*time.Second)
		if err := rt.srv.WebhookStep(wctx, rt.raft.IsLeader()); err != nil && ctx.Err() == nil {
			log.Warn("webhook", "error", err)
		}
		wcancel()
		// The webhook event alert.identity_limit (ADR-0104 item 9): the leader compares the snapshot with its last step;
		// then it starts an identity epoch of a group when a list of the mode certificate is over the limit (plan 77 §4.4).
		ictx, icancel := context.WithTimeout(ctx, 50*time.Second)
		if err := rt.srv.IdentityLimitStep(ictx, rt.raft.IsLeader()); err != nil && ctx.Err() == nil {
			log.Warn("the limit of the identity of the caller", "error", err)
		}
		icancel()
		// The reports of the devices (plan 65 §3.6): the window of the day on the leader, the deletion on each node.
		rpctx, rpcancel := context.WithTimeout(ctx, 50*time.Second)
		if err := rt.srv.ReportStep(rpctx, rt.raft.IsLeader()); err != nil && ctx.Err() == nil {
			log.Warn("reports", "error", err)
		}
		rpcancel()
		// The automatic backups (release 0.37, plan 44 §3.5): the leader uploads in the background; each node checks.
		bctx, bcancel := context.WithTimeout(ctx, 50*time.Second)
		if err := rt.srv.BackupAutoStep(bctx, rt.raft.IsLeader()); err != nil && ctx.Err() == nil {
			log.Warn("automatic backup", "error", err)
		}
		bcancel()
		leaseSize := rt.cfg.IPLeaseSize
		if leaseSize <= 0 {
			leaseSize = 64
		}
		lctx, lcancel := context.WithTimeout(ctx, 10*time.Second)
		if err := rt.srv.KeepLease(lctx, min(leaseSize, 256)); err != nil && ctx.Err() == nil {
			log.Warn("IP pool lease", "error", err)
		}
		lcancel()
		// The rotation of the CA of this node, and the signatures of the rotations of other nodes (ADR-0047).
		cctx, ccancel := context.WithTimeout(ctx, 30*time.Second)
		rt.caRound(cctx)
		rt.keysRound(cctx)
		ccancel()
		// The signature round (plans/23): this node signs the manifests of approved change sets as a voter.
		sctx, scancel := context.WithTimeout(ctx, 10*time.Second)
		if _, err := rt.srv.SignManifests(sctx); err != nil && ctx.Err() == nil {
			log.Warn("manifest signatures", "error", err)
		}
		scancel()
		select {
		case <-ctx.Done():
			// A stop is not a failure: after 5 s, the remaining connections are closed.
			sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := hs.Shutdown(sctx); err != nil {
				log.Warn("connections closed at the stop", "error", err)
				hs.Close()
			}
			if errors.Is(context.Cause(ctx), errRestart) {
				return errRestart
			}
			if errors.Is(context.Cause(ctx), ErrStaleVoter) {
				return context.Cause(ctx)
			}
			return nil
		case err := <-errc:
			return err
		case <-rt.raft.Fatal():
			hs.Close()
			return rt.raft.Err()
		case <-changed:
		case <-ticker.C:
		}
	}
}

// ReadNodeCert reads the NodeCert of the root (nil without a root).
func ReadNodeCert(dir string) (*signv1.Signed, error) {
	b, err := os.ReadFile(filepath.Join(dir, "keys", "node-cert.pb"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := &signv1.Signed{}
	return s, proto.Unmarshal(b, s)
}

// x25519Public returns the public key of an X25519 private key.
func x25519Public(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// readKey reads an X25519 key of keys/ (nil keys when the file does not exist; an encrypted file without its
// wrapping key is an error, ADR-0100). A node without keys/credential.key is not a credential node.
func readKey(files *keyFiles, file, pemType string) (*[32]byte, *[32]byte, error) {
	b, err := files.read(file)
	if err != nil {
		return nil, nil, err
	}
	if b == nil {
		return nil, nil, nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != pemType || len(blk.Bytes) != 32 {
		return nil, nil, fmt.Errorf("servernode: keys/%s is not a %s", file, strings.ToLower(pemType))
	}
	var priv, pub [32]byte
	copy(priv[:], blk.Bytes)
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, nil, err
	}
	copy(pub[:], p)
	return &pub, &priv, nil
}

// nodePeers are the server nodes of the newest cluster manifest (plans/23): of the replicated state, or of the
// chain that `server join` stored before the state exists. Their TLS key pins, and their addresses: the overlay
// address first (Nebula between the nodes, plans/02), then the API endpoints.
type nodePeers struct {
	mu      sync.Mutex
	db      *sql.DB
	dir     string
	apiPort uint16 // the API port of a node of an older manifest without API endpoints
}

func (p *nodePeers) setDB(db *sql.DB) {
	p.mu.Lock()
	p.db = db
	p.mu.Unlock()
}

// current returns the nodes of the newest manifest.
func (p *nodePeers) current() []*signv1.ManifestNode {
	p.mu.Lock()
	db := p.db
	p.mu.Unlock()
	var signed *signv1.Signed
	if db != nil {
		var raw []byte
		if db.QueryRow(`SELECT signed FROM manifests ORDER BY version DESC LIMIT 1`).Scan(&raw) == nil {
			signed = &signv1.Signed{}
			if proto.Unmarshal(raw, signed) != nil {
				signed = nil
			}
		}
	}
	if signed == nil {
		if chain := trustChain(p.dir); len(chain) > 0 {
			signed = chain[len(chain)-1]
		}
	}
	m := &signv1.Manifest{}
	if signed == nil || proto.Unmarshal(signed.GetBody(), m) != nil {
		return nil
	}
	return m.GetNodes()
}

func (p *nodePeers) NodeOfPin(pin []byte) (string, bool) {
	for _, n := range p.current() {
		if bytes.Equal(n.GetTlsSpkiHash(), pin) {
			return n.GetId(), true
		}
	}
	// The pin of a node before the rotation of its keys, during the overlap (F11c): its client certificate.
	p.mu.Lock()
	db := p.db
	p.mu.Unlock()
	var id string
	if db != nil && db.QueryRow(`SELECT k.node_id FROM node_keys k JOIN nodes n ON n.id = k.node_id
		WHERE k.prev_tls_spki_hash = ? AND k.rotated_ms > ? AND n.state = 'active'`, pin,
		time.Now().Add(-server.KeyOverlap).UnixMilli()).Scan(&id) == nil {
		return id, true
	}
	return "", false
}

func (p *nodePeers) IsVoter(id string) bool {
	for _, n := range p.current() {
		if n.GetId() == id {
			return n.GetRole() == signv1.ManifestNode_ROLE_VOTER
		}
	}
	return false
}

func (p *nodePeers) Pin(id string) ([]byte, bool) {
	for _, n := range p.current() {
		if n.GetId() == id {
			return n.GetTlsSpkiHash(), true
		}
	}
	return nil, false
}

func (p *nodePeers) Addresses(id string) []string {
	var node *signv1.ManifestNode
	for _, n := range p.current() {
		if n.GetId() == id {
			node = n
		}
	}
	p.mu.Lock()
	db := p.db
	p.mu.Unlock()
	return nodeAddresses(node, p.apiPort, db)
}

// nodeAddresses are the addresses of the API of a node of a manifest: the overlay address (from db, if known)
// first, then the API endpoints.
func nodeAddresses(node *signv1.ManifestNode, apiPort uint16, db *sql.DB) []string {
	if node == nil {
		return nil
	}
	id := node.GetId()
	port := strconv.Itoa(int(apiPort))
	var api []string
	for _, e := range node.GetApiEndpoints() {
		if hp, ok := apiHostPort(e); ok {
			api = append(api, hp)
			if _, pt, err := net.SplitHostPort(hp); err == nil {
				port = pt
			}
		}
	}
	if len(api) == 0 { // an older manifest: the hosts of the Nebula endpoints with the API port of this node
		for _, e := range node.GetEndpoints() {
			if host, _, err := net.SplitHostPort(e); err == nil {
				api = append(api, net.JoinHostPort(host, port))
			}
		}
	}
	var out []string
	var ip4 string
	if db != nil && db.QueryRow(`SELECT ip4 FROM nodes WHERE id = ?`, id).Scan(&ip4) == nil && ip4 != "" {
		out = append(out, net.JoinHostPort(ip4, port))
	}
	return append(out, api...)
}

// reconcileMembers adds the active nodes of the state to Raft (plans/23). A new node starts as a non-voter: a voter
// that does not run yet would stop the quorum (2 voters, one missing). The leader promotes a node with the role
// voter when it was a non-voter for 10 s and the leader reaches it. Only the leader changes the Raft configuration.
func (rt *runtime) reconcileMembers() {
	if !rt.raft.IsLeader() {
		return
	}
	servers, err := rt.raft.Servers()
	if err != nil {
		return
	}
	rows, err := rt.srv.StateDB().Query(`SELECT id, role FROM nodes WHERE state = 'active'`)
	if err != nil {
		return
	}
	roles := map[string]string{}
	for rows.Next() {
		var id, role string
		if rows.Scan(&id, &role) == nil {
			roles[id] = role
		}
	}
	if rows.Err() != nil || len(roles) == 0 {
		rows.Close()
		return // never change the membership from an incomplete list
	}
	rows.Close()
	if rt.nonvoterSince == nil {
		rt.nonvoterSince = map[string]time.Time{}
	}
	for id, role := range roles {
		voter, member := servers[id]
		switch {
		case !member:
			if err := rt.raft.AddNonvoter(id, 10*time.Second); err != nil {
				rt.log.Warn("add node to Raft", "node", id, "error", err)
				continue
			}
			rt.nonvoterSince[id] = time.Now()
			rt.log.Info("node added to Raft as a non-voter", "node", id, "role", role)
		case !voter && role == "voter":
			since, ok := rt.nonvoterSince[id]
			if !ok {
				rt.nonvoterSince[id] = time.Now()
				continue
			}
			if time.Since(since) < 10*time.Second || rt.reachable == nil || !rt.reachable(id) {
				continue
			}
			if err := rt.raft.AddVoter(id, 30*time.Second); err != nil {
				rt.log.Warn("promote node to voter", "node", id, "error", err)
				continue
			}
			delete(rt.nonvoterSince, id)
			rt.log.Info("node promoted to voter", "node", id)
		case voter && role == "nonvoter":
			if err := rt.raft.DemoteVoter(id, 30*time.Second); err != nil {
				rt.log.Warn("demote node", "node", id, "error", err)
				continue
			}
			rt.log.Info("node demoted to non-voter", "node", id)
		}
	}
	// Removed nodes (RemoveNode): out of Raft. The leader removes itself last; Raft then elects a new leader.
	for id := range servers {
		if _, ok := roles[id]; ok || id == rt.cfg.NodeID {
			continue
		}
		if err := rt.raft.RemoveServer(id, 30*time.Second); err != nil {
			rt.log.Warn("remove node from Raft", "node", id, "error", err)
			continue
		}
		delete(rt.nonvoterSince, id)
		rt.log.Info("node removed from Raft", "node", id)
	}
	if _, ok := roles[rt.cfg.NodeID]; !ok {
		if err := rt.raft.RemoveServer(rt.cfg.NodeID, 30*time.Second); err != nil {
			rt.log.Warn("remove this node from Raft", "error", err)
		} else {
			rt.log.Info("this node was removed: it left Raft")
		}
	}
}

// credentialShares shares the credential key with the other credential nodes, or takes it from the share of this
// node and stores it in keys/credential.key (plans/07, plans/23).
func (rt *runtime) credentialShares(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store := func(priv *[32]byte) {
		if err := rt.files.write(credentialKeyFile, pem.EncodeToMemory(&pem.Block{Type: "MAGRATHEA CREDENTIAL KEY",
			Bytes: priv[:]})); err != nil {
			rt.log.Error("store the credential key", "error", err)
		}
	}
	// A share for this node: the first key, or a new key after a rotation by another node.
	if priv, err := rt.srv.OpenCredentialShare(cctx, rt.sharePub, rt.sharePriv); err != nil {
		rt.log.Error("credential key share", "error", err)
	} else if priv != nil {
		store(priv)
	}
	if dropped, err := rt.srv.DropStaleCredentialKey(cctx); err != nil {
		rt.log.Warn("credential key", "error", err)
	} else if dropped {
		if err := rt.files.remove(credentialKeyFile); err != nil {
			rt.log.Error("delete the credential key", "error", err)
		}
	}
	if !rt.srv.HasCredentialKey() {
		return
	}
	if priv, err := rt.srv.RotateCredentialKey(cctx); err != nil && ctx.Err() == nil {
		rt.log.Warn("new credential key", "error", err)
	} else if priv != nil {
		store(priv)
	}
	if _, err := rt.srv.ShareCredentialKey(cctx); err != nil && ctx.Err() == nil {
		rt.log.Warn("credential key share", "error", err)
	}
	// ADR-0078: the key in the state, for the statements of the voters.
	if ok, err := rt.srv.RecordCredentialKey(cctx); err != nil && ctx.Err() == nil {
		rt.log.Warn("record the credential key", "error", err)
	} else if ok {
		rt.log.Info("credential key recorded in the state")
	}
}

// watchVoters runs the automatic voter management on the leader (plans/23, questions 96 and 98): when a voter is
// unreachable for longer than the limit, or the cluster has fewer voters than the target, it recommends the
// promotion of a reachable non-voter. An owner or admin applies the recommendation.
func (rt *runtime) watchVoters(ctx context.Context) {
	limit := 24 * time.Hour
	if d, err := time.ParseDuration(rt.cfg.VoterUnreachableLimit); err == nil && d > 0 {
		limit = d
	}
	interval := min(30*time.Second, max(limit/4, time.Second))
	since := map[string]time.Time{}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if rt.raft.IsLeader() && rt.reachable != nil {
			if err := rt.checkVoters(ctx, limit, since); err != nil && ctx.Err() == nil {
				rt.log.Warn("voter management", "error", err)
			}
		} else {
			clear(since)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (rt *runtime) checkVoters(ctx context.Context, limit time.Duration, since map[string]time.Time) error {
	db := rt.srv.StateDB()
	var management string
	var target int
	if err := db.QueryRowContext(ctx, `SELECT voter_management, voter_target FROM networks`).Scan(&management, &target); err != nil {
		return err
	}
	if management != "automatic" {
		return nil // the FSM deleted a recommendation with the setting manual
	}
	type node struct{ id, name, role string }
	rows, err := db.QueryContext(ctx, `SELECT id, name, role FROM nodes WHERE state = 'active' ORDER BY name`)
	if err != nil {
		return err
	}
	var nodes []node
	for rows.Next() {
		var n node
		if err := rows.Scan(&n.id, &n.name, &n.role); err != nil {
			rows.Close()
			return err
		}
		nodes = append(nodes, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	now := time.Now()
	voters := 0
	var missing *node
	for i, n := range nodes {
		if n.role != "voter" {
			continue
		}
		voters++
		if n.id == rt.cfg.NodeID || rt.reachable(n.id) {
			delete(since, n.id)
			continue
		}
		if since[n.id].IsZero() {
			since[n.id] = now
		}
		if missing == nil && now.Sub(since[n.id]) > limit {
			missing = &nodes[i]
		}
	}
	var rec *raftv1.RecommendVoter
	if missing != nil || voters < target {
		for _, n := range nodes {
			if n.role != "nonvoter" || !rt.reachable(n.id) {
				continue
			}
			rec = &raftv1.RecommendVoter{PromoteNodeId: n.id,
				Reason: fmt.Sprintf("%d voters, target %d", voters, target)}
			if missing != nil {
				rec.VoterNodeId, rec.SinceMs = missing.id, since[missing.id].UnixMilli()
				rec.Reason = fmt.Sprintf("voter %s unreachable since %s", missing.name, since[missing.id].UTC().Format(time.RFC3339))
			}
			break
		}
	}
	return rt.srv.Recommend(ctx, rec)
}

// trackFreshness checks every 2 s whether the state of this node is current (raftnode.CheckFresh), and stores the
// time in <dir>/fresh-at once a minute: after a restart without quorum, the staleness continues from it.
func (rt *runtime) trackFreshness(ctx context.Context) {
	file := filepath.Join(rt.dir, "fresh-at")
	if b, err := os.ReadFile(file); err == nil {
		if ms, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			rt.freshAt.Store(ms)
		}
	}
	var written time.Time
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		if rt.raft.CheckFresh() {
			now := time.Now()
			rt.freshAt.Store(now.UnixMilli())
			if now.Sub(written) >= time.Minute {
				if err := generation.WriteFileAtomic(file, []byte(strconv.FormatInt(now.UnixMilli(), 10)+"\n"), 0o640); err != nil {
					rt.log.Warn("store the freshness", "error", err)
				}
				written = now
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// updateExport follows the network setting of the OTLP export (plans/12).
func (rt *runtime) updateExport(ctx context.Context) {
	if rt.export == nil {
		return
	}
	var endpoint string
	if err := rt.srv.StateDB().QueryRowContext(ctx, `SELECT otlp_endpoint FROM networks`).Scan(&endpoint); err != nil {
		return
	}
	if err := rt.export.Set(ctx, endpoint); err != nil {
		rt.log.Warn("OTLP export", "error", err)
	}
}

// exportAudit sends the new audit events of this node to syslog and to the OTLP endpoint of the network (F22).
func (rt *runtime) exportAudit(ctx context.Context) {
	var endpoint string
	if err := rt.srv.StateDB().QueryRowContext(ctx, `SELECT otlp_endpoint FROM networks`).Scan(&endpoint); err != nil {
		return
	}
	if rt.auditOTLP != nil && rt.auditOTLP.Name() != "otlp "+endpoint {
		_ = rt.auditOTLP.Close()
		rt.auditOTLP = nil
	}
	if rt.auditOTLP == nil && endpoint != "" {
		o, err := auditexport.NewOTLP(ctx, endpoint, rt.cfg.NodeID)
		if err != nil {
			rt.log.Warn("audit export", "error", err)
		}
		rt.auditOTLP = o
	}
	var sinks []auditexport.Sink
	if rt.auditSyslog != nil {
		sinks = append(sinks, rt.auditSyslog)
	}
	if rt.auditOTLP != nil {
		sinks = append(sinks, rt.auditOTLP)
	}
	if len(sinks) > 0 {
		xctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		rt.srv.ExportAudit(xctx, sinks)
		cancel()
	}
}

func sortedCopy(l []string) []string {
	out := slices.Clone(l)
	slices.Sort(out)
	return out
}

// signerState returns the state of the guard of the signer process (S-08, ADR-0057); nil without one.
func signerState(k signer.Keys) func(context.Context) (string, error) {
	if c, ok := k.(*signer.Client); ok {
		return c.GuardStatus
	}
	return nil
}

// keyProtection is how the node keeps the wrapping keys of its keys (plan 57 step i, plan 69 §3.6): the weaker one of
// the answer of the signer process and own(), the protection of the key files of the server process (ADR-0100). Keys
// in this process (no signer process) are plain files.
func keyProtection(k signer.Keys, own func() string) func(context.Context) (string, error) {
	c, ok := k.(*signer.Client)
	if !ok {
		return func(context.Context) (string, error) { return signer.ProtectionNone, nil }
	}
	return func(ctx context.Context) (string, error) {
		p, err := c.KeyProtection(ctx)
		if err != nil {
			return "", err
		}
		if p == "" { // a signer without the report: only the server process
			return own(), nil
		}
		return weakerProtection(p, own()), nil
	}
}

// spool is the spool folder of the backups (nil: none).
func (nw *network) spool() string {
	if nw == nil {
		return ""
	}
	return nw.backupSpool
}
