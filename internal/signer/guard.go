package signer

// The guard of the signer (ADR-0052, release 0.18, question 179): when the newest verified manifest requires the
// entitlements, the signer issues a certificate only with the signatures of a majority of the voters of that manifest
// on an entitlement with the same content. The signer does not trust its server: the manifest chain is verified
// from the network fingerprint in its directory (written at the setup or by an install step); the newest manifest
// is kept, so a server can not show an older one; the time is the clock of the signer.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/k8stoken"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// The files of the guard in the directory of the signer.
const (
	FingerprintFile = "network-fingerprint" // hex; root writes it (server init/join, magrathea install)
	chainFile       = "manifest-chain.pb"   // the newest verified manifest chain, from version 1
	manifestFile    = "manifest.pb"         // older releases: the newest manifest without its chain (S-595)
	// requiredFile is the mark (S-08, ADR-0057): a verified manifest required the entitlements. It stays, also when
	// the kept manifest is lost.
	requiredFile = "entitlements-required"
)

// errNoEntitlement is the refusal of a certificate without an entitlement.
var errNoEntitlement = errors.New("signer: no entitlement of a majority of the voters for this certificate (ADR-0052)")

// errGuard is a refusal of the guard because of its own state (S-08, ADR-0057): no legacy mode.
var errGuard = errors.New("signer: refused")

type guard struct {
	dir     string
	now     func() time.Time
	nodePub func() []byte // the node key of this signer: its node in the manifest (the lease of a queued device)
	mu      sync.Mutex
	replay  k8stoken.Replay // the used ServiceAccount tokens of proxies (plan 56 §5.2)
}

// clock is the clock of the signer (S-09); a test can fix it.
var clock = time.Now

func newGuard(dir string, nodePub func() []byte) *guard {
	return &guard{dir: dir, now: clock, nodePub: nodePub}
}

// fingerprint returns the network fingerprint of the directory; nil: none yet (no check).
func (g *guard) fingerprint() ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(g.dir, FingerprintFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(b)))
}

// newest returns the newest verified manifest: of the chain of the request, verified from fp, or of the kept chain.
func (g *guard) newest(fp []byte, chain []*signv1.Signed) (*signv1.Manifest, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	kept, err := g.kept(fp)
	if err != nil {
		return nil, err
	}
	old, limit, err := g.oldFile()
	if err != nil {
		return nil, err
	}
	best := kept
	// A chain that does not verify: the kept one stays.
	if c, err := verifyChain(chain, fp); err == nil && (kept == nil ||
		kept.Current().GetNetworkId() == c.Current().GetNetworkId() && c.Current().GetVersion() > kept.Current().GetVersion()) {
		best = c
	}
	if best == nil {
		return nil, nil
	}
	if old != nil && limit > best.Current().GetVersion() {
		// The server can be one version behind: the old manifest is then the next one of the chain.
		if best, err = verifyChain(append(slices.Clone(best.Signed(0)), old), fp); err != nil {
			return nil, fmt.Errorf("%w: the manifest chain is older than the kept manifest %s (version %d)", errGuard,
				manifestFile, limit)
		}
	}
	if best != kept {
		raw, err := proto.Marshal(&signv1.ManifestChain{Manifests: best.Signed(0)})
		if err != nil {
			return nil, err
		}
		if err := generation.WriteFileAtomic(filepath.Join(g.dir, chainFile), raw, 0o600); err != nil {
			return nil, err
		}
	}
	if old != nil {
		if err := os.Remove(filepath.Join(g.dir, manifestFile)); err != nil {
			return nil, err
		}
	}
	return best.Current(), nil
}

// verifyChain verifies a manifest chain from version 1 with the network fingerprint.
func verifyChain(chain []*signv1.Signed, fp []byte) (*manifest.Chain, error) {
	if len(chain) == 0 {
		return nil, errors.New("no manifest chain")
	}
	c, err := manifest.New(chain[0], fp)
	if err != nil {
		return nil, err
	}
	for _, next := range chain[1:] {
		if err := c.Append(next); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// kept returns the kept chain (nil: none), verified from the pin at each read (S-595). S-08: a kept chain that the
// signer can not read, or that does not verify, is an error (a refusal), not "none".
func (g *guard) kept(fp []byte) (*manifest.Chain, error) {
	raw, err := os.ReadFile(filepath.Join(g.dir, chainFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: the kept manifest chain: %v", errGuard, err)
	}
	m := &signv1.ManifestChain{}
	if err = proto.Unmarshal(raw, m); err == nil {
		var c *manifest.Chain
		if c, err = verifyChain(m.GetManifests(), fp); err == nil {
			return c, nil
		}
	}
	return nil, fmt.Errorf("%w: the kept manifest chain does not verify from the network fingerprint: %v (remove %s; the "+
		"server sends the chain again)", errGuard, err, chainFile)
}

// oldFile returns the kept manifest of an older release and its version (nil: none). It has no chain, so the signer can
// not verify it alone: it is only a lower limit of the version, until the first verified chain (S-595).
func (g *guard) oldFile() (*signv1.Signed, uint64, error) {
	raw, err := os.ReadFile(filepath.Join(g.dir, manifestFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, fmt.Errorf("%w: the kept manifest: %v", errGuard, err)
	}
	s, m := &signv1.Signed{}, &signv1.Manifest{}
	if proto.Unmarshal(raw, s) != nil || proto.Unmarshal(s.GetBody(), m) != nil {
		return nil, 0, fmt.Errorf("%w: the kept manifest can not be read (remove %s; the server sends the chain again)",
			errGuard, manifestFile)
	}
	return s, m.GetVersion(), nil
}

// required reports whether the mark of the requirement is there.
func (g *guard) required() (bool, error) {
	_, err := os.Stat(filepath.Join(g.dir, requiredFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// pin returns the pin, or a refusal without one (S-08: no legacy mode).
func (g *guard) pin() ([]byte, error) {
	fp, err := g.fingerprint()
	if err != nil {
		return nil, fmt.Errorf("%w: the network fingerprint: %v", errGuard, err)
	}
	if len(fp) == 0 {
		return nil, fmt.Errorf("%w: the signer has no network fingerprint (magrathea signer -repair-fingerprint <hex>)",
			errGuard)
	}
	return fp, nil
}

// status is the state of the guard for the status of the node (S-08): empty when it can issue, else the reason of
// the refusals. A signer without a kept manifest yet is not a refusal: the next request brings the chain.
func (g *guard) status() string {
	fp, err := g.pin()
	if err != nil {
		return err.Error()
	}
	g.mu.Lock()
	if _, err = g.kept(fp); err == nil {
		_, _, err = g.oldFile()
	}
	g.mu.Unlock()
	if err != nil {
		return err.Error()
	}
	return ""
}

// voters verifies the manifest chain from the pin and returns the pin, the newest verified manifest and the vote keys
// of its voters. No keys (nil, no error): the entitlements are not required (no check). No pin or no verified
// manifest: a refusal (S-08).
func (g *guard) voters(chain []*signv1.Signed) ([]byte, *signv1.Manifest, map[string][]byte, error) {
	fp, err := g.pin()
	if err != nil {
		return nil, nil, nil, err
	}
	m, err := g.newest(fp, chain)
	if err != nil {
		return nil, nil, nil, err
	}
	if m == nil {
		return nil, nil, nil, fmt.Errorf("%w: no verified manifest (the request has no manifest chain from the network "+
			"fingerprint)", errGuard)
	}
	marked, err := g.required()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: the mark of the requirement: %v", errGuard, err)
	}
	if m.GetEntitlementsRequired() && !marked {
		if err := generation.WriteFileAtomic(filepath.Join(g.dir, requiredFile), []byte("1\n"), 0o600); err != nil {
			return nil, nil, nil, err
		}
		marked = true
	}
	if !marked {
		return fp, m, nil, nil
	}
	keys := map[string][]byte{}
	for _, n := range m.GetNodes() {
		if n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			keys[n.GetId()] = manifest.VoteKey(n)
		}
	}
	return fp, m, keys, nil
}

// check refuses the request when the signer has no pin or no verified manifest (S-08), or when the newest verified
// manifest (or the mark) requires the entitlements and the request has no majority of the voters on the same
// content.
func (g *guard) check(r *signerv1.IssueRequest) error {
	fp, m, keys, err := g.voters(r.GetManifests())
	if err != nil || keys == nil {
		return err
	}
	now := g.now().UnixMilli()
	if q := r.GetQueued(); q != nil {
		return g.checkQueued(r, q, m, fp, keys, now)
	}
	if r.GetKind() == statemodel.KindK8sProxy {
		return g.checkK8sProxy(r, m, keys, now)
	}
	seen := map[string]bool{}
	for _, s := range r.GetEntitlements() {
		e := &raftv1.Entitlement{}
		if proto.Unmarshal(s.GetBody(), e) != nil || seen[e.GetVoterId()] || keys[e.GetVoterId()] == nil {
			continue
		}
		if sign.VerifyAll(sign.PurposeEntitlement, s, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
			Key: keys[e.GetVoterId()]}) != nil {
			continue
		}
		if e.GetNetworkId() != m.GetNetworkId() || e.GetValidUntilMs() <= now || !matches(r, e) {
			continue
		}
		seen[e.GetVoterId()] = true
	}
	if len(seen) < sign.Majority(len(keys)) {
		return fmt.Errorf("%w: %d of %d voters", errNoEntitlement, len(seen), len(keys))
	}
	return nil
}

// matches reports whether the request is a certificate that the entitlement gives.
func matches(r *signerv1.IssueRequest, e *raftv1.Entitlement) bool {
	if r.GetSubjectId() == "" || r.GetSubjectId() != e.GetSubjectId() || !bytes.Equal(r.GetPublicKey(), e.GetNebulaPubkey()) ||
		!samePrefixes(r.GetNetworks(), e.GetNetworks()) || !withinLifetime(r, e) {
		return false
	}
	switch r.GetKind() {
	case "bootstrap": // the device ID, only mg:bootstrap, no unsafe networks
		return r.GetName() == e.GetSubjectId() && slices.Equal(sorted(r.GetGroups()), sorted(pki.BootstrapGroups())) &&
			len(r.GetUnsafeNetworks()) == 0
	case "operational", "node", "unmanaged":
		return e.GetOperational() && r.GetName() == e.GetName() && slices.Equal(sorted(r.GetGroups()), sorted(e.GetGroups())) &&
			samePrefixes(r.GetUnsafeNetworks(), e.GetUnsafeNetworks())
	}
	return false
}

// withinLifetime reports whether the lifetime of the request is at most the one of the entitlement (S-09, ADR-0057;
// 0: no limit, an entitlement before the gate).
func withinLifetime(r *signerv1.IssueRequest, e *raftv1.Entitlement) bool {
	most := e.GetMaxLifetimeMs()
	if r.GetKind() == "bootstrap" {
		most = e.GetBootstrapLifetimeMs()
	}
	return most == 0 || r.GetLifetimeMs() <= most
}

func sorted(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// samePrefixes compares two lists of prefixes as sets of their canonical forms.
func samePrefixes(a, b []string) bool {
	canon := func(l []string) []string {
		out := make([]string, 0, len(l))
		for _, s := range l {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil
			}
			out = append(out, p.String())
		}
		slices.Sort(out)
		return out
	}
	ca, cb := canon(a), canon(b)
	return ca != nil && cb != nil && slices.Equal(ca, cb)
}

// agreed returns the content of the entitlement of the subject that a majority of the voters signed, valid at now
// (nil: none).
func agreed(sigs []*signv1.Signed, keys map[string][]byte, networkID, subject string, now int64) *raftv1.Entitlement {
	votes := map[string]map[string]bool{} // the content -> the voters
	contents := map[string]*raftv1.Entitlement{}
	for _, s := range sigs {
		e := &raftv1.Entitlement{}
		if proto.Unmarshal(s.GetBody(), e) != nil || keys[e.GetVoterId()] == nil || e.GetSubjectId() != subject ||
			e.GetNetworkId() != networkID || e.GetValidUntilMs() <= now {
			continue
		}
		if sign.VerifyAll(sign.PurposeEntitlement, s, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
			Key: keys[e.GetVoterId()]}) != nil {
			continue
		}
		c := proto.Clone(e).(*raftv1.Entitlement)
		c.VoterId, c.TimeMs, c.ValidUntilMs = "", 0, 0
		k, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
		if err != nil {
			continue
		}
		if votes[string(k)] == nil {
			votes[string(k)], contents[string(k)] = map[string]bool{}, c
		}
		votes[string(k)][e.GetVoterId()] = true
	}
	for k, v := range votes {
		if len(v) >= sign.Majority(len(keys)) {
			return contents[k]
		}
	}
	return nil
}

// checkQueued checks the certificate of a device of the local queue (the enrollment without quorum, plan 30 step 3):
// a majority on its token and on the lease of this node, the token proof over its EnrollBody, and the request
// within them.
func (g *guard) checkQueued(r *signerv1.IssueRequest, q *raftv1.EnrollDevice, m *signv1.Manifest, fp []byte,
	keys map[string][]byte, now int64) error {
	refuse := func(why string) error { return fmt.Errorf("%w: a queued device: %s", errNoEntitlement, why) }
	body := &apiv1.EnrollBody{}
	if err := proto.Unmarshal(q.GetEnrollBody(), body); err != nil {
		return refuse("no EnrollBody")
	}
	var tokenID string
	for _, s := range r.GetTokenEntitlements() {
		e := &raftv1.Entitlement{}
		if proto.Unmarshal(s.GetBody(), e) == nil && e.GetKind() == "token" {
			tokenID = e.GetSubjectId()
			break
		}
	}
	tok := agreed(r.GetTokenEntitlements(), keys, m.GetNetworkId(), tokenID, now)
	if tok == nil || tok.GetKind() != "token" {
		return refuse("no token entitlement of a majority of the voters")
	}
	self := g.self(m)
	lease := agreed(r.GetLeaseEntitlements(), keys, m.GetNetworkId(), "lease:"+self, now)
	if self == "" || lease == nil || lease.GetKind() != "lease" {
		return refuse("no lease entitlement of this node of a majority of the voters")
	}
	proof := &signv1.Signed{Body: q.GetEnrollBody(), Signatures: q.GetTokenProof()}
	if err := sign.VerifyAll(sign.PurposeEnrollToken, proof, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: tok.GetProofPubkey()}); err != nil {
		return refuse("the token proof")
	}
	switch {
	case !bytes.Equal(body.GetTokenHash(), tok.GetTokenHash()) || !bytes.Equal(q.GetTokenHash(), tok.GetTokenHash()):
		return refuse("another token")
	case !bytes.Equal(body.GetNebulaPubkey(), r.GetPublicKey()) || !bytes.Equal(body.GetNetworkFingerprint(), fp):
		return refuse("another key or network")
	case body.GetTimeMs() >= tok.GetExpiresMs():
		return refuse("the token was expired")
	case r.GetSubjectId() != q.GetDeviceId():
		return refuse("another device")
	}
	if !withinLifetime(r, tok) {
		return refuse("a lifetime longer than the voters authorize")
	}
	// The addresses: a host number of the lease, in both networks.
	ok := false
	for _, h := range lease.GetHosts() {
		a4, a6, err := statemodel.LeaseAddrs(lease.GetCidr4(), lease.GetCidr6(), h)
		if err != nil {
			continue
		}
		b4, b6 := netip.PrefixFrom(a4, mustBits(lease.GetCidr4())).String(), netip.PrefixFrom(a6, mustBits(lease.GetCidr6())).String()
		if samePrefixes(r.GetNetworks(), []string{b4, b6}) {
			ok = true
			break
		}
	}
	if !ok {
		return refuse("an address that is not in the lease of this node")
	}
	switch r.GetKind() {
	case "bootstrap":
		if r.GetName() == q.GetDeviceId() && slices.Equal(sorted(r.GetGroups()), sorted(pki.BootstrapGroups())) &&
			len(r.GetUnsafeNetworks()) == 0 {
			return nil
		}
	case "operational":
		if len(tok.GetGroups()) > 0 && r.GetName() == body.GetDeviceName()+"."+tok.GetZone() &&
			slices.Equal(sorted(r.GetGroups()), sorted(tok.GetGroups())) && len(r.GetUnsafeNetworks()) == 0 {
			return nil
		}
	}
	return refuse("the certificate is not the one of the token")
}

// self returns the ID of the node of this signer in the manifest (empty: none).
func (g *guard) self(m *signv1.Manifest) string {
	for _, n := range m.GetNodes() {
		if g.nodePub != nil && bytes.Equal(n.GetApiPubkey(), g.nodePub()) {
			return n.GetId()
		}
	}
	return ""
}

// checkK8sProxy checks the certificate of the proxy of a Kubernetes Service (plan 56 §5.5): a majority of the voters
// on the entitlement of its publication, the certificate of that entitlement for each key, and a valid ServiceAccount
// token of the publication (checked against the signed issuer, audience and keys at the clock of the signer). The
// signer uses each token one time (in memory, until a restart; the state machine refuses a used token too, S-332). It
// needs no new signature for a new key: a restart of a proxy without quorum.
func (g *guard) checkK8sProxy(r *signerv1.IssueRequest, m *signv1.Manifest, keys map[string][]byte, now int64) error {
	refuse := func(why string) error { return fmt.Errorf("%w: a Kubernetes proxy: %s", errNoEntitlement, why) }
	e := agreed(r.GetEntitlements(), keys, m.GetNetworkId(), r.GetSubjectId(), now)
	switch {
	case e == nil || e.GetKind() != statemodel.KindK8sProxy || !e.GetOperational():
		return refuse("no entitlement of the publication of a majority of the voters")
	case r.GetName() != e.GetName() || !slices.Equal(sorted(r.GetGroups()), sorted(e.GetGroups())) ||
		!samePrefixes(r.GetNetworks(), e.GetNetworks()) || len(r.GetUnsafeNetworks()) != 0 || len(r.GetPublicKey()) != 32:
		return refuse("the certificate is not the one of the publication")
	case !withinLifetime(r, e):
		return refuse("a lifetime longer than the voters authorize")
	}
	jwks, err := k8stoken.ParseJWKS(e.GetK8SJwks())
	if err != nil {
		return refuse("the signed keys of the cluster: " + err.Error())
	}
	c, err := k8stoken.Verify(r.GetK8SToken(), k8stoken.Expect{Issuer: e.GetK8SIssuer(), Audience: e.GetK8SAudience(),
		Keys: jwks}, time.UnixMilli(now))
	if err != nil {
		return refuse("the token: " + err.Error())
	}
	if c.Namespace != e.GetK8SNamespace() || c.ServiceAccount != e.GetK8SServiceAccount() ||
		c.ServiceAccountUID != e.GetK8SServiceAccountUid() {
		return refuse("the token is not of the ServiceAccount of the publication")
	}
	// The statement of the enrollment (AttestK8s) used the token for this key (S-331).
	// Plan 66 §5: the binding also has the signing key of the statement ServiceIdKey.
	if !g.replay.UseFor(c, proxyKeys(r.GetPublicKey(), r.GetServiceid().GetSigningPubkey()), time.UnixMilli(now)) {
		return refuse("the token was used before")
	}
	return nil
}

// k8sBind is the binding of a used token: the kind and the key.
func k8sBind(kind string, key []byte) []byte { return append([]byte(kind+"\x00"), key...) }

// k8sSkew is the largest difference of the time of a statement from the clock of the signer.
const k8sSkew = 5 * time.Minute

// k8sSessionLife is the longest session of an operator (plan 56 §5.3).
const k8sSessionLife = time.Hour

// attestK8s checks a statement of a ServiceAccount token (S-331, S-333 of SR-2026-12-15) and returns its purpose and
// its body. A session: the token of the ServiceAccount of the operator in the entitlement of the cluster; an
// enrollment: the token of the ServiceAccount of the publication in its entitlement. Both need a majority of the
// voters, and a statement whose fields are the ones of the token, of this node and of the clock of the signer. Each
// token gives one statement (the same enrollment again is permitted: the certificate of the key follows). Without
// the requirement of the entitlements the signer signs without a check (as Issue).
func (g *guard) attestK8s(r *signerv1.AttestK8SRequest) (sign.Purpose, proto.Message, error) {
	refuse := func(why string) error { return fmt.Errorf("%w: a Kubernetes statement: %s", errNoEntitlement, why) }
	var purpose sign.Purpose
	var body proto.Message
	sess, enr := &signv1.K8SSession{}, &signv1.K8SEnrollment{}
	switch {
	case len(r.GetSession()) > 0 && len(r.GetEnrollment()) == 0:
		if proto.Unmarshal(r.GetSession(), sess) != nil {
			return "", nil, refuse("a malformed session")
		}
		purpose, body = sign.PurposeK8sSession, sess
	case len(r.GetEnrollment()) > 0 && len(r.GetSession()) == 0:
		if proto.Unmarshal(r.GetEnrollment(), enr) != nil {
			return "", nil, refuse("a malformed enrollment")
		}
		purpose, body = sign.PurposeK8sEnrollment, enr
	default:
		return "", nil, refuse("not exactly one of a session and an enrollment")
	}
	_, m, keys, err := g.voters(r.GetManifests())
	if err != nil {
		return "", nil, err
	}
	if keys == nil {
		return purpose, body, nil
	}
	now := g.now()
	near := func(ms int64) bool { d := now.Sub(time.UnixMilli(ms)); return d < k8sSkew && d > -k8sSkew }
	self := g.self(m)
	subject, kind := sess.GetClusterId(), statemodel.KindK8sCluster
	workload := enr.GetWorkloadClassId() != ""
	switch {
	case purpose == sign.PurposeK8sEnrollment && workload && enr.GetPublicationId() != "":
		return "", nil, refuse("an enrollment of a publication and of a workload class")
	case purpose == sign.PurposeK8sEnrollment && workload:
		// Plan 73 §13 d3: an instance of a workload class with the token of the ServiceAccount of the class.
		subject, kind = enr.GetWorkloadClassId(), statemodel.KindK8sWorkload
	case purpose == sign.PurposeK8sEnrollment:
		subject, kind = enr.GetPublicationId(), statemodel.KindK8sProxy
	}
	e := agreed(r.GetEntitlements(), keys, m.GetNetworkId(), subject, now.UnixMilli())
	if e == nil || e.GetKind() != kind {
		return "", nil, refuse("no entitlement of a majority of the voters for " + subject)
	}
	jwks, err := k8stoken.ParseJWKS(e.GetK8SJwks())
	if err != nil {
		return "", nil, refuse("the signed keys of the cluster: " + err.Error())
	}
	c, err := k8stoken.Verify(r.GetToken(), k8stoken.Expect{Issuer: e.GetK8SIssuer(), Audience: e.GetK8SAudience(),
		Keys: jwks}, now)
	if err != nil {
		return "", nil, refuse("the token: " + err.Error())
	}
	if c.Namespace != e.GetK8SNamespace() || c.ServiceAccount != e.GetK8SServiceAccount() {
		return "", nil, refuse("the token is not of the ServiceAccount of the entitlement")
	}
	var bind []byte
	if purpose == sign.PurposeK8sSession {
		switch {
		case sess.GetVersion() != 1 || sess.GetNetworkId() != m.GetNetworkId() || self == "" ||
			sess.GetIssuerNodeId() != self || len(sess.GetPublicKey()) != 32:
			return "", nil, refuse("the session is not for this network, this node and an Ed25519 key")
		case !near(sess.GetIssuedMs()) || sess.GetExpiresMs() <= sess.GetIssuedMs() ||
			sess.GetExpiresMs()-sess.GetIssuedMs() > k8sSessionLife.Milliseconds():
			return "", nil, refuse("the times of the session")
		case sess.GetPod() != c.Namespace+"/"+c.Pod || sess.GetPodUid() != c.PodUID || sess.GetKubernetesNode() != c.Node:
			return "", nil, refuse("the pod of the session is not the one of the token")
		}
		bind = k8sBind("session", sess.GetPublicKey())
	} else {
		switch {
		case workload && c.ServiceAccountUID != e.GetK8SServiceAccountUid():
			return "", nil, refuse("the token is not of the ServiceAccount of the workload class")
		case !workload && (!e.GetOperational() || c.ServiceAccountUID != e.GetK8SServiceAccountUid()):
			return "", nil, refuse("the token is not of the ServiceAccount of the publication")
		case enr.GetVersion() != 1 || enr.GetNetworkId() != m.GetNetworkId() || self == "" || enr.GetNodeId() != self ||
			len(enr.GetNebulaPubkey()) != 32 || len(enr.GetSigningPubkey()) == 0 || !near(enr.GetTimeMs()):
			return "", nil, refuse("the enrollment is not for this network, this node, a Nebula key and the time of the signer")
		case !bytes.Equal(enr.GetTokenHash(), c.Hash[:]) || enr.GetTokenIatMs() != c.IssuedAt.UnixMilli() ||
			enr.GetTokenExpMs() != c.Expiry.UnixMilli() || enr.GetNamespace() != c.Namespace ||
			enr.GetServiceAccount() != c.ServiceAccount || enr.GetServiceAccountUid() != c.ServiceAccountUID ||
			enr.GetPod() != c.Pod || enr.GetPodUid() != c.PodUID || enr.GetKubernetesNode() != c.Node:
			return "", nil, refuse("the enrollment is not the one of the token")
		}
		bind = proxyKeys(enr.GetNebulaPubkey(), enr.GetSigningPubkey())
		if workload {
			bind = workloadKeys(enr.GetNebulaPubkey(), enr.GetSigningPubkey())
		}
	}
	if !g.replay.UseFor(c, bind, now) {
		return "", nil, refuse("the token was used before")
	}
	return purpose, body, nil
}

// mustBits returns the prefix length of a network (0 for a bad one: no address matches).
func mustBits(cidr string) int {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return 0
	}
	return p.Bits()
}
