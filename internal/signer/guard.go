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

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// The files of the guard in the directory of the signer.
const (
	FingerprintFile = "network-fingerprint" // hex; root writes it (server init/join, magrathea install)
	manifestFile    = "manifest.pb"         // the newest verified manifest (signed)
)

// errNoEntitlement is the refusal of a certificate without an entitlement.
var errNoEntitlement = errors.New("signer: no entitlement of a majority of the voters for this certificate (ADR-0052)")

type guard struct {
	dir string
	now func() time.Time
	mu  sync.Mutex
}

func newGuard(dir string) *guard { return &guard{dir: dir, now: time.Now} }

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

// newest returns the newest verified manifest: the chain of the request, verified from fp, or the kept one.
func (g *guard) newest(fp []byte, chain []*signv1.Signed) (*signv1.Manifest, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var kept *signv1.Manifest
	if raw, err := os.ReadFile(filepath.Join(g.dir, manifestFile)); err == nil {
		s, m := &signv1.Signed{}, &signv1.Manifest{}
		if proto.Unmarshal(raw, s) == nil && proto.Unmarshal(s.GetBody(), m) == nil {
			kept = m
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(chain) == 0 {
		return kept, nil
	}
	c, err := manifest.New(chain[0], fp)
	if err == nil {
		for _, next := range chain[1:] {
			if err = c.Append(next); err != nil {
				break
			}
		}
	}
	if err != nil || (kept != nil && kept.GetNetworkId() != c.Current().GetNetworkId()) {
		return kept, nil // a chain that does not verify: the kept manifest stays
	}
	if kept != nil && c.Current().GetVersion() <= kept.GetVersion() {
		return kept, nil
	}
	raw, err := proto.Marshal(c.Signed(c.Current().GetVersion() - 1)[0])
	if err != nil {
		return nil, err
	}
	if err := generation.WriteFileAtomic(filepath.Join(g.dir, manifestFile), raw, 0o600); err != nil {
		return nil, err
	}
	return c.Current(), nil
}

// check refuses the request when the newest verified manifest requires the entitlements and the request has no
// majority of the voters on the same content.
func (g *guard) check(r *signerv1.IssueRequest) error {
	fp, err := g.fingerprint()
	if err != nil || fp == nil {
		return err // no fingerprint yet: the install step did not run; nothing is required
	}
	m, err := g.newest(fp, r.GetManifests())
	if err != nil {
		return err
	}
	if m == nil || !m.GetEntitlementsRequired() {
		return nil
	}
	keys := map[string][]byte{}
	for _, n := range m.GetNodes() {
		if n.GetRole() == signv1.ManifestNode_ROLE_VOTER {
			keys[n.GetId()] = manifest.VoteKey(n)
		}
	}
	now := g.now().UnixMilli()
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
		!samePrefixes(r.GetNetworks(), e.GetNetworks()) {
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
