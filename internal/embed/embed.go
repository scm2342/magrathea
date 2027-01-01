// Package embed is the agent core of an instance of a workload class (plan 73 §5): Nebula and the enrollment in the
// process of an application, without root. The C library libmagrathea-embed (plan 73 §7) wraps it.
//
// An instance enrolls with a class token or with a Kubernetes ServiceAccount token, keeps its keys in a key directory
// (also encrypted) or only in memory, renews its certificate with its own key, follows the configuration with the
// agreement of a second server node, and answers in the overlay only on the ports of its listeners. It has no
// outbound rules: the replies of an accepted connection use its conntrack entry.
package embed

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/internal/sign"
)

// Config is the configuration of an instance from the application.
type Config struct {
	// Join is the join text of the class (MGJ1 or a join link): the network fingerprint, the endpoints and the TLS
	// pins of the server nodes, and with a class token also the token. The fingerprint is the trust anchor: the
	// instance verifies the manifest chain from it, and the signature of the descriptor against the chain. An
	// enrollment needs a descriptor that did not end, in both modes (S-641); a start from the key directory does not.
	Join string
	// Token is a class token (mgw_…) in place of the token of the join text; only for the first enrollment.
	Token string
	// K8sTokenFile is the file of a projected ServiceAccount token (the kubelet renews it): the ServiceAccount mode.
	K8sTokenFile string
	// Class is the name of the class; necessary in the ServiceAccount mode (empty: the class of the join text).
	Class string
	// Instance is the instance name (a DNS label); empty: the name of the token, else a name of the server node. In
	// the ServiceAccount mode: the pod of the token.
	Instance string
	// StateDir is the key directory; empty: the keys only in memory (only in the ServiceAccount mode).
	StateDir string
	// WrappingKey (32 bytes) encrypts the state file; nil: not encrypted.
	WrappingKey []byte
	// MaxConns is the limit of the open connections of all listeners (0: overlayproxy.DefaultMaxConns).
	MaxConns int
	// MaxConnsPerCaller is the limit of the open connections of one caller (its overlay address), checked before the
	// queue of Accept (plan 78 §4.6); 0: no limit.
	MaxConnsPerCaller int
	// Version is the version of the library (the status report; the feature gate).
	Version string
	Log     *slog.Logger
	// Now is the clock (nil: time.Now).
	Now func() time.Time
}

// Capabilities are the capabilities of this core (WorkloadEnrollBody.capabilities, the status report), sorted. The
// server nodes read device/service-identity-cert from the status report: only then an instance gets the mode
// certificate (plan 77 §4.7, ADR-0104 item 7).
var Capabilities = []string{devfeature.ServiceIdentityCert, "workload/listen-v1"}

// Instance is a running instance.
type Instance struct {
	cfg  Config
	log  *slog.Logger
	now  func() time.Time
	sd   *signv1.SignedDescriptor
	desc *signv1.Descriptor
	fp   []byte
	keys string  // the protection: KeysMemory, KeysFile, KeysEncrypted
	dir  *keyDir // nil: memory

	mu        sync.Mutex
	nebulaKey []byte
	signing   ed25519.PrivateKey
	signer    sign.Signer
	device    string
	name      string
	cert      []byte // the operational certificate (PEM)
	chain     *manifest.Chain
	bundle    *apiv1.ConfigBundle
	refetch   bool // a start from the state file (no caller table): ask for the configuration at once
	nebula    *overlayproxy.Nebula
	conns     map[*conn]bool
	nconns    int
	perCaller map[netip.Addr]int // the open connections of each caller
	// callerWarned is the time of the last log line of the limit for each caller.
	callerWarned map[netip.Addr]time.Time
	lastErr      string
	saveErr      string // S-639: the last write of the state failed (empty: it passed)
	stopped      bool
	manifests    bool // ask for newer manifests at the next check

	cancel  context.CancelFunc
	done    chan struct{} // closed when the goroutine of the instance ends
	running chan struct{} // closed when Nebula runs
	pending []*Listener   // the listeners before Nebula runs
	// peerCert replaces the certificate of the tunnel of a caller (tests); nil: Nebula.
	peerCert func(netip.Addr) *callertable.PeerCert
}

// Status is the status of an instance (plan 73 §7).
type Status struct {
	Enrolled  bool
	Device    string
	Name      string    // the certificate name: <instance>.<class>.<zone>
	NotAfter  time.Time // the end of the certificate
	Keys      string    // memory, file or encrypted
	Running   bool      // Nebula runs (the first start is done)
	LastError string
}

// check checks the configuration and returns the protection of the keys.
func (c *Config) check() (string, error) {
	switch {
	case c.Join == "":
		return "", errors.New("embed: no join text")
	case c.K8sTokenFile != "" && c.Token != "":
		return "", errors.New("embed: a class token and a ServiceAccount token: give only one")
	case c.StateDir == "" && c.K8sTokenFile == "":
		// Plan 73 §4: a class token with many uses is a long-lived secret.
		return "", errors.New("embed: keys only in memory need a ServiceAccount token: give a key directory")
	case c.WrappingKey != nil && len(c.WrappingKey) != 32:
		return "", fmt.Errorf("embed: the wrapping key has %d bytes, not 32", len(c.WrappingKey))
	case c.WrappingKey != nil && c.StateDir == "":
		return "", errors.New("embed: a wrapping key needs a key directory")
	}
	switch {
	case c.StateDir == "":
		return KeysMemory, nil
	case c.WrappingKey != nil:
		return KeysEncrypted, nil
	}
	return KeysFile, nil
}

// Start starts an instance and returns at once (plan 73 DR-7): a configuration or a key directory that is not
// valid is an error now; the rest runs in a goroutine until Stop. The goroutine takes the state of the key directory
// when its certificate is valid (no server node is necessary; an expired certificate is renewed first), else it
// enrolls with new keys; it tries again after an error (Status has the last error). Then Nebula runs with the
// listeners, and the goroutine renews the certificate and follows the configuration. Listen operates before that,
// and Accept waits.
func Start(cfg Config) (*Instance, error) {
	keys, err := cfg.check()
	if err != nil {
		return nil, err
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	sd, err := joindesc.Parse(cfg.Join)
	if err != nil {
		return nil, fmt.Errorf("embed: the join text: %w", err)
	}
	d, err := joindesc.Peek(sd)
	if err != nil {
		return nil, fmt.Errorf("embed: the join text: %w", err)
	}
	if cfg.Class == "" { // plan 73 §14: the join text of a class with a ServiceAccount names it
		cfg.Class = d.GetWorkloadClass()
	}
	if cfg.K8sTokenFile != "" && cfg.Class == "" {
		return nil, errors.New("embed: the ServiceAccount mode needs the class name (the configuration or the join " +
			"text of the class)")
	}
	in := &Instance{cfg: cfg, log: cfg.Log, now: cfg.Now, sd: sd, desc: d, fp: d.GetNetworkFingerprint(), keys: keys,
		conns: map[*conn]bool{}, running: make(chan struct{})}
	if cfg.StateDir != "" {
		if in.dir, err = openKeyDir(cfg.StateDir, cfg.WrappingKey); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	in.cancel, in.done = cancel, make(chan struct{})
	go in.main(ctx)
	return in, nil
}

// The pauses between two tries of the first start (the enrollment or the renewal of an expired certificate).
const (
	firstRetry = 5 * time.Second
	maxRetry   = 5 * time.Minute
)

// main is the goroutine of the instance: the first start with tries, Nebula and the listeners, then run.
func (in *Instance) main(ctx context.Context) {
	defer close(in.done)
	for pause := firstRetry; ; pause = min(2*pause, maxRetry) {
		err := in.boot(ctx)
		if err == nil {
			break
		}
		in.log.Warn("the start of the instance failed: try again", "error", err, "pause", pause)
		in.setError(err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
	in.setError(nil)
	close(in.running)
	in.run(ctx)
}

// boot takes the state or enrolls, and starts Nebula with the listeners.
func (in *Instance) boot(ctx context.Context) error {
	restored, err := in.restore(ctx)
	if err != nil {
		return err
	}
	if !restored {
		if err := in.enroll(ctx); err != nil {
			return err
		}
	}
	return in.start()
}

// Wait waits until Nebula runs (nil), or until ctx ends (the error has the last error of the start).
func (in *Instance) Wait(ctx context.Context) error {
	select {
	case <-in.running:
		return nil
	case <-in.done:
		return ErrStopped
	case <-ctx.Done():
		if e := in.Status().LastError; e != "" {
			return fmt.Errorf("%w: %s", ctx.Err(), e)
		}
		return ctx.Err()
	}
}

// restore takes the state of the key directory. It reports whether the certificate is valid now.
func (in *Instance) restore(ctx context.Context) (bool, error) {
	if in.dir == nil {
		return false, nil
	}
	st, err := in.dir.load()
	if err != nil || st == nil {
		return false, err
	}
	if string(st.Fingerprint) != string(in.fp) {
		return false, errors.New("embed: the key directory is of another network")
	}
	chain, err := chainOf(st.Manifests, in.fp)
	if err != nil {
		return false, fmt.Errorf("embed: the state file: %w", err)
	}
	b := &apiv1.ConfigBundle{}
	if err := proto.Unmarshal(st.Bundle, b); err != nil {
		return false, fmt.Errorf("embed: the state file: %w", err)
	}
	in.mu.Lock()
	in.setKeys(st.NebulaKey, ed25519.NewKeyFromSeed(st.SigningKey))
	in.device, in.name, in.cert, in.chain, in.bundle, in.refetch = st.DeviceID, st.Instance, st.Cert, chain, b, true
	in.mu.Unlock()
	if !in.certValid(in.now()) {
		in.log.Info("the certificate of the state is not valid: renew", "device", st.DeviceID)
		if err := in.renew(ctx); err != nil {
			return false, err
		}
	}
	in.log.Info("started from the key directory", "device", st.DeviceID, "instance", st.Instance)
	return true, nil
}

// setKeys sets the keys. The caller holds in.mu.
func (in *Instance) setKeys(nebulaKey []byte, signing ed25519.PrivateKey) {
	in.nebulaKey, in.signing, in.signer = nebulaKey, signing, sign.NewEd25519Signer(signing)
}

// chainOf verifies a manifest chain from the fingerprint.
func chainOf(ms [][]byte, fp []byte) (*manifest.Chain, error) {
	var chain *manifest.Chain
	for _, raw := range ms {
		s := &signv1.Signed{}
		if err := proto.Unmarshal(raw, s); err != nil {
			return nil, err
		}
		if chain == nil {
			var err error
			if chain, err = manifest.New(s, fp); err != nil {
				return nil, err
			}
			continue
		}
		if err := chain.Append(s); err != nil {
			return nil, err
		}
	}
	if chain == nil {
		return nil, errors.New("no manifest")
	}
	return chain, nil
}

// signedChain verifies a manifest chain of an answer from the fingerprint.
func signedChain(ms []*signv1.Signed, fp []byte) (*manifest.Chain, error) {
	if len(ms) == 0 {
		return nil, errors.New("no manifest")
	}
	chain, err := manifest.New(ms[0], fp)
	if err != nil {
		return nil, err
	}
	for _, m := range ms[1:] {
		if err := chain.Append(m); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

// credential returns the credential of an enrollment: the class token, or the ServiceAccount token from its file.
// In both modes the join text must be valid (S-641): the signature of a node of the chain and its end.
func (in *Instance) credential(chain *manifest.Chain) (classToken, k8sToken string, err error) {
	v, err := joindesc.Verify(in.sd, chain, in.now())
	if errors.Is(err, joindesc.ErrExpired) {
		end := ""
		if d, perr := joindesc.Peek(in.sd); perr == nil {
			end = " at " + time.UnixMilli(d.GetExpiresMs()).UTC().Format(time.RFC3339)
		}
		return "", "", fmt.Errorf("embed: the join text ended%s: an admin makes a new one", end)
	}
	if err != nil {
		return "", "", fmt.Errorf("embed: the join text: %w", err)
	}
	if in.cfg.K8sTokenFile != "" {
		b, err := os.ReadFile(in.cfg.K8sTokenFile)
		if err != nil {
			return "", "", fmt.Errorf("embed: the ServiceAccount token: %w", err)
		}
		return "", strings.TrimSpace(string(b)), nil
	}
	classToken = v.Token
	if in.cfg.Token != "" {
		classToken = in.cfg.Token
	}
	if !strings.HasPrefix(classToken, joindesc.WorkloadTokenPrefix) {
		return "", "", errors.New("embed: no class token (mgw_…) in the configuration or the join text")
	}
	return classToken, "", nil
}

// enrollTarget is an endpoint for the enrollment with its TLS pins.
type enrollTarget struct {
	url  string
	pins [][]byte
}

// enrollTargets returns the endpoints of the join text with its pins, then the API endpoints of the other nodes of
// the verified chain (nil: none) with their pins (S-630): one stopped node does not stop an enrollment.
func (in *Instance) enrollTargets(chain *manifest.Chain) []enrollTarget {
	var out []enrollTarget
	seen := map[string]bool{}
	for _, ep := range in.desc.GetEndpoints() {
		out, seen[ep] = append(out, enrollTarget{url: ep, pins: in.desc.GetPins()}), true
	}
	if chain == nil {
		return out
	}
	for _, n := range chain.Current().GetNodes() {
		pin := n.GetTlsSpkiHash()
		if len(pin) == 0 {
			continue
		}
		for _, ep := range n.GetApiEndpoints() {
			if !seen[ep] {
				out, seen[ep] = append(out, enrollTarget{url: ep, pins: [][]byte{pin}}), true
			}
		}
	}
	return out
}

// fetchChain gets the manifest chain from an endpoint of the descriptor (or of the chain of the state) and verifies
// it from the fingerprint.
func (in *Instance) fetchChain(ctx context.Context) (*manifest.Chain, error) {
	in.mu.Lock()
	known := in.chain
	in.mu.Unlock()
	var errs []error
	for _, t := range in.enrollTargets(known) {
		c := apiv1connect.NewEnrollServiceClient(apiclient.New(t.pins, nil, ""), t.url)
		r, err := c.GetNetworkManifests(ctx, connect.NewRequest(&apiv1.GetNetworkManifestsRequest{}))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.url, err))
			continue
		}
		return signedChain(r.Msg.GetManifests(), in.fp)
	}
	return nil, noAnswer("embed: no endpoint of the join text answered", errs)
}

// enroll enrolls the instance with new keys (EnrollWorkload).
func (in *Instance) enroll(ctx context.Context) error {
	chain, err := in.fetchChain(ctx)
	if err != nil {
		return err
	}
	classToken, k8sToken, err := in.credential(chain)
	if err != nil {
		return err
	}
	nk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	body := &apiv1.WorkloadEnrollBody{Version: 1, NetworkFingerprint: in.fp, Class: in.cfg.Class,
		Instance: in.cfg.Instance, NebulaPubkey: nk.PublicKey().Bytes(), SigningPubkey: signing.Public().(ed25519.PublicKey),
		TimeMs: in.now().UnixMilli(), Keys: in.keys, VersionText: in.cfg.Version, Capabilities: Capabilities}
	req := &apiv1.EnrollWorkloadRequest{K8SToken: k8sToken}
	if classToken != "" {
		h := joindesc.TokenHash(classToken)
		body.TokenHash = h
	}
	signed, err := sign.SignMessage(sign.PurposeWorkloadEnroll, body, sign.NewEd25519Signer(signing))
	if err != nil {
		return err
	}
	req.Body = signed
	if classToken != "" {
		proof, err := sign.Sign(sign.PurposeWorkloadToken, signed.GetBody(), joindesc.TokenProofKey(classToken))
		if err != nil {
			return err
		}
		req.TokenProof = proof.GetSignatures()
	}
	var errs []error
	for _, t := range in.enrollTargets(chain) {
		c := apiv1connect.NewEnrollServiceClient(apiclient.New(t.pins, nil, ""), t.url)
		res, err := c.EnrollWorkload(ctx, connect.NewRequest(req))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.url, err))
			if connect.CodeOf(err) != connect.CodeUnavailable { // a refusal is the same at each node
				break
			}
			continue
		}
		return in.accept(res.Msg, nk.Bytes(), signing)
	}
	return noAnswer("embed: the enrollment", errs)
}

// accept takes the answer of an enrollment: the chain (verified from the fingerprint), the certificate (for the own
// key) and the configuration; then it writes the state.
func (in *Instance) accept(res *apiv1.EnrollWorkloadResponse, nebulaKey []byte, signing ed25519.PrivateKey) error {
	e := res.GetEnrollment()
	chain, err := signedChain(e.GetManifests(), in.fp)
	if err != nil {
		return fmt.Errorf("embed: the manifest chain: %w", err)
	}
	crt := e.GetCerts().GetOperationalCert()
	c, _, err := cert.UnmarshalCertificateFromPEM(crt)
	if err != nil {
		return fmt.Errorf("embed: the certificate: %w", err)
	}
	pub, err := ecdh.X25519().NewPrivateKey(nebulaKey)
	if err != nil {
		return err
	}
	if string(c.PublicKey()) != string(pub.PublicKey().Bytes()) {
		return errors.New("embed: the certificate is not for the key of the instance")
	}
	if e.GetConfig() == nil {
		return errors.New("embed: the answer has no configuration")
	}
	in.mu.Lock()
	in.setKeys(nebulaKey, signing)
	in.device, in.name, in.cert, in.chain, in.bundle = e.GetDeviceId(), res.GetInstance(), crt, chain, e.GetConfig()
	in.mu.Unlock()
	in.log.Info("enrolled", "device", e.GetDeviceId(), "name", c.Name(), "not_after", c.NotAfter())
	in.persist()
	return nil
}

// persist writes the state into the key directory (not in the memory mode). An error stays in the status until a
// write passes (S-639): the instance operates, but a start without the state must enroll again, and the enrollment
// used a use of its token (a token with one use is used up: a new token is necessary).
func (in *Instance) persist() {
	if in.dir == nil {
		return
	}
	in.mu.Lock()
	st := &state{Version: 1, Fingerprint: in.fp, DeviceID: in.device, Instance: in.name, NebulaKey: in.nebulaKey,
		SigningKey: in.signing.Seed(), Cert: in.cert}
	for _, s := range in.chain.Signed(0) {
		if b, err := proto.Marshal(s); err == nil {
			st.Manifests = append(st.Manifests, b)
		}
	}
	b := proto.CloneOf(in.bundle)
	in.mu.Unlock()
	b.WorkloadIdentity = nil // the logins of the callers stay in memory
	var err error
	if st.Bundle, err = proto.Marshal(b); err == nil {
		err = in.dir.save(st)
	}
	in.mu.Lock()
	in.saveErr = ""
	if err != nil {
		in.saveErr = "the state of the instance is not saved: " + err.Error()
	}
	in.mu.Unlock()
	if err != nil {
		in.log.Warn("the state of the instance is not saved", "error", err)
	}
}

// setError records the last error for the status (nil: none).
func (in *Instance) setError(err error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.lastErr = ""
	if err != nil {
		in.lastErr = err.Error()
	}
}

// certValid reports whether the certificate is valid at now.
func (in *Instance) certValid(now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	c, _, err := cert.UnmarshalCertificateFromPEM(in.cert)
	return err == nil && now.After(c.NotBefore()) && now.Before(c.NotAfter())
}

// Status returns the status of the instance.
func (in *Instance) Status() Status {
	in.mu.Lock()
	defer in.mu.Unlock()
	s := Status{Enrolled: in.device != "", Device: in.device, Keys: in.keys, LastError: in.lastErr}
	if in.saveErr != "" {
		s.LastError = in.saveErr
	}
	select {
	case <-in.running:
		s.Running = true
	default:
	}
	if c, _, err := cert.UnmarshalCertificateFromPEM(in.cert); err == nil {
		s.Name, s.NotAfter = c.Name(), c.NotAfter()
	}
	return s
}

// Leave removes the device of the instance (a scale-down; as LeaveNetwork of a device), deletes the keys (the file
// instance of the key directory) and stops the instance.
func (in *Instance) Leave(ctx context.Context) error {
	select {
	case <-in.running:
	default:
		return errors.New("embed: the instance has not started yet")
	}
	in.mu.Lock()
	netID, device, signer := in.chain.Current().GetNetworkId(), in.device, in.signer
	in.mu.Unlock()
	signed, err := sign.SignMessage(sign.PurposeLeave, &signv1.DeviceSelfRevocation{Version: 1, NetworkId: netID,
		DeviceId: device, TimeMs: in.now().UnixMilli()}, signer)
	if err != nil {
		return err
	}
	var errs []error
	left := false
	for _, t := range in.targets(false) {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := apiv1connect.NewEnrollServiceClient(apiclient.New(in.allPins(), nil, ""), t.url).LeaveNetwork(cctx,
			connect.NewRequest(&apiv1.LeaveNetworkRequest{Revocation: signed}))
		cancel()
		if err == nil {
			left = true
			break
		}
		errs = append(errs, fmt.Errorf("%s: %w", t.url, err))
	}
	if !left {
		return noAnswer("embed: leave", errs)
	}
	in.log.Info("the instance left its network", "device", device)
	return in.left()
}

// left stops the instance after its leave and deletes its state before it releases the lock of the key directory
// (S-640): a second process with the lock does not find the keys of the old device.
func (in *Instance) left() error { return in.stop(true) }

// Stop stops the goroutine of the instance, Nebula and the listeners, and releases the key directory.
func (in *Instance) Stop() { _ = in.stop(false) }

// stop is Stop; remove: it deletes the state before it releases the key directory.
func (in *Instance) stop(remove bool) error {
	in.mu.Lock()
	if in.stopped {
		in.mu.Unlock()
		if remove && in.dir != nil {
			return errors.New("embed: the instance stopped before the leave: delete the file instance of the key " +
				"directory")
		}
		return nil
	}
	in.stopped = true
	in.mu.Unlock()
	in.cancel()
	<-in.done
	in.mu.Lock()
	n, pending := in.nebula, in.pending
	in.nebula, in.pending = nil, nil
	in.mu.Unlock()
	for _, l := range pending {
		l.fail(ErrStopped)
	}
	if n != nil {
		n.Close()
	}
	var err error
	if in.dir != nil {
		if remove {
			err = in.dir.remove()
		}
		in.dir.close()
	}
	return err
}

// target is an API endpoint and its server node (empty: not known; only for calls without a signed request).
type target struct{ url, node string }

// targets returns the API endpoints: those of the join text, then those of the manifest with their nodes. signed:
// only targets with a node; without endpoints in the manifest, each endpoint of the join text with each node.
func (in *Instance) targets(signed bool) []target {
	in.mu.Lock()
	defer in.mu.Unlock()
	var out []target
	if !signed {
		for _, e := range in.desc.GetEndpoints() {
			out = append(out, target{url: e})
		}
	}
	nodes := in.chain.Current().GetNodes()
	for _, n := range nodes {
		for _, e := range n.GetApiEndpoints() {
			out = append(out, target{url: e, node: n.GetId()})
		}
	}
	if signed && len(out) == 0 {
		for _, e := range in.desc.GetEndpoints() {
			for _, n := range nodes {
				out = append(out, target{url: e, node: n.GetId()})
			}
		}
	}
	return out
}

// allPins returns the TLS pins of the verified manifest, or those of the join text when the manifest has none.
func (in *Instance) allPins() [][]byte {
	in.mu.Lock()
	defer in.mu.Unlock()
	var out [][]byte
	for _, n := range in.chain.Current().GetNodes() {
		if h := n.GetTlsSpkiHash(); len(h) > 0 {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		out = slices.Clone(in.desc.GetPins())
	}
	return out
}

// network is the fingerprint of the network in hex (the field network of an identity).
func (in *Instance) network() string { return hex.EncodeToString(in.fp) }

// noAnswer is the error after the tries of each endpoint: the errors of the endpoints, or a clear text when there was
// no endpoint to ask (a nil error in %w gives the text "%!w(<nil>)").
func noAnswer(what string, errs []error) error {
	if len(errs) == 0 {
		return fmt.Errorf("%s: no endpoint of a server node to ask", what)
	}
	return fmt.Errorf("%s: %w", what, errors.Join(errs...))
}
