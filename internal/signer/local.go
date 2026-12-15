package signer

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// KeyOverlap is the time after a rotation of the node keys (F11c, ADR-0048) in which the node also shows its old
// TLS identity.
const KeyOverlap = 30 * 24 * time.Hour

// The protections of the wrapping key (plan 57 step i).
const (
	ProtectionCredential = "credential" // a systemd credential sealed with the TPM and the host key (Linux)
	ProtectionHost       = "host"       // a systemd credential sealed only with the host key (no TPM; S-366)
	ProtectionFile       = "file"       // a file of the signer user (OpenBSD and FreeBSD): root and the disk have it
	ProtectionNone       = "none"       // no wrapping key: plain key files (a lab, a node without the signer process)
)

// Files are the key files of a node: plain files (Plain) or encrypted files (keystore.Store, ADR-0049).
type Files interface {
	Read(name string) ([]byte, error)
	Write(name string, content []byte) error
	Exists(name string) bool
	Rename(from, to string) error
	Remove(name string) error
}

// Plain is Files in a directory without encryption (a node without the signer process; the tests).
type Plain string

func (p Plain) path(name string) string { return filepath.Join(string(p), name) }

// Read is Files.Read.
func (p Plain) Read(name string) ([]byte, error) { return os.ReadFile(p.path(name)) }

// Write is Files.Write: 0640 for a certificate (.crt), else 0600.
func (p Plain) Write(name string, content []byte) error {
	mode := os.FileMode(0o600)
	if strings.HasSuffix(name, ".crt") {
		mode = 0o640
	}
	return generation.WriteFileAtomic(p.path(name), content, mode)
}

// Exists is Files.Exists.
func (p Plain) Exists(name string) bool {
	_, err := os.Stat(p.path(name))
	return err == nil
}

// Rename is Files.Rename.
func (p Plain) Rename(from, to string) error { return os.Rename(p.path(from), p.path(to)) }

// Remove is Files.Remove.
func (p Plain) Remove(name string) error {
	if err := os.Remove(p.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// The CA files (ADR-0047): ca.* is the current CA of the manifest, ca-next.* the next CA, ca-proposed.* a new CA
// that waits for the signatures of its manifest.
const (
	CACurrent  = "ca"
	CANext     = "ca-next"
	CAProposed = "ca-proposed"
)

// Local has the keys of a node in its Files: the signer process, or the server node without one.
type Local struct {
	f Files
	// Protection is how the wrapping key of the key files is kept (ProtectionCredential, ProtectionFile or
	// ProtectionNone; plan 57 step i): the signer reports it to the server node. Set it before Serve.
	Protection string

	mu        sync.Mutex
	node      ed25519.PrivateKey
	vote      ed25519.PrivateKey // nil: the node key votes
	prev      ed25519.PrivateKey // the node key before the last rotation, during KeyOverlap
	prevSince time.Time
}

func parseEd25519(b []byte) (ed25519.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("signer: a key file is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signer: a key file is not an Ed25519 key")
	}
	return key, nil
}

// MarshalEd25519 returns the PKCS #8 PEM of an Ed25519 key (the format of the key files).
func MarshalEd25519(key ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func (l *Local) loadKey(name string) (ed25519.PrivateKey, error) {
	if !l.f.Exists(name) {
		return nil, nil
	}
	b, err := l.f.Read(name)
	if err != nil {
		return nil, err
	}
	return parseEd25519(b)
}

func (l *Local) writeKey(name string, key ed25519.PrivateKey) error {
	b, err := MarshalEd25519(key)
	if err != nil {
		return err
	}
	return l.f.Write(name, b)
}

// NewLocal opens the keys of f: node.key, and vote.key, node-old.key when they exist. It completes a rotation of
// the CA files that a stop interrupted.
func NewLocal(f Files, now time.Time) (*Local, error) {
	l := &Local{f: f}
	if err := l.repairCAFiles(); err != nil {
		return nil, err
	}
	var err error
	if l.node, err = l.loadKey("node.key"); err != nil {
		return nil, err
	}
	if l.node == nil {
		return nil, errors.New("signer: no node.key")
	}
	if l.vote, err = l.loadKey("vote.key"); err != nil {
		return nil, err
	}
	l.loadPrevious(now)
	return l, nil
}

// loadPrevious loads the node key before the last rotation during the overlap; after it, its files go.
func (l *Local) loadPrevious(now time.Time) {
	b, err := l.f.Read("node-old.since")
	if err != nil {
		return
	}
	ms, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || now.Sub(time.UnixMilli(ms)) > KeyOverlap {
		_ = l.f.Remove("node-old.key")
		_ = l.f.Remove("node-old.since")
		return
	}
	if k, err := l.loadKey("node-old.key"); err == nil {
		l.prev, l.prevSince = k, time.UnixMilli(ms)
	}
}

// NodePublic returns the node key.
func (l *Local) NodePublic() ed25519.PublicKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.node.Public().(ed25519.PublicKey)
}

// Node returns the signer of the node key (its purposes).
func (l *Local) Node() sign.Signer {
	l.mu.Lock()
	defer l.mu.Unlock()
	return NodeSigner(l.node)
}

// Vote returns the signer of the vote key, or nil without one.
func (l *Local) Vote() sign.Signer {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.vote == nil {
		return nil
	}
	return VoteSigner(l.vote)
}

// VotePublic returns the vote key, or nil.
func (l *Local) VotePublic() ed25519.PublicKey {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.vote == nil {
		return nil
	}
	return l.vote.Public().(ed25519.PublicKey)
}

// Handshake returns the TLS 1.3 signer of the node key.
func (l *Local) Handshake() crypto.Signer {
	l.mu.Lock()
	defer l.mu.Unlock()
	return HandshakeSigner(l.node)
}

// CertKeys returns the certificates of the identity key, with the previous key during the overlap.
func (l *Local) CertKeys() tlspin.CertKeys {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.prev
	if prev != nil && time.Since(l.prevSince) > KeyOverlap { // a long-running signer: the overlap ends
		prev, l.prev = nil, nil
		_ = l.f.Remove("node-old.key")
		_ = l.f.Remove("node-old.since")
	}
	return tlspin.LocalKeys{Key: l.node, Previous: prev, Handshake: HandshakeSigner(l.node)}
}

func (l *Local) loadCA(name string) (*pki.CA, []byte, error) {
	if !l.f.Exists(name + ".crt") {
		return nil, nil, nil
	}
	certPEM, err := l.f.Read(name + ".crt")
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := l.f.Read(name + ".key")
	if err != nil {
		return nil, nil, err
	}
	ca, err := pki.LoadCA(certPEM, keyPEM)
	return ca, certPEM, err
}

func (l *Local) writeCA(name string, ca *pki.CA) error {
	certPEM, keyPEM, err := ca.MarshalPEM()
	if err != nil {
		return err
	}
	// The key first: a certificate file without its key is not a CA of the node.
	if err := l.f.Write(name+".key", keyPEM); err != nil {
		return err
	}
	return l.f.Write(name+".crt", certPEM)
}

// renameCA moves the CA files from to to (the key last: until then, the old files of to stay complete).
func (l *Local) renameCA(from, to string) error {
	if err := l.f.Rename(from+".crt", to+".crt"); err != nil {
		return err
	}
	return l.f.Rename(from+".key", to+".key")
}

// repairCAFiles completes a renameCA that a stop interrupted between the certificate and the key.
func (l *Local) repairCAFiles() error {
	for _, p := range [][2]string{{CANext, CACurrent}, {CAProposed, CANext}} {
		if !l.f.Exists(p[0]+".crt") && l.f.Exists(p[0]+".key") {
			if err := l.f.Rename(p[0]+".key", p[1]+".key"); err != nil {
				return err
			}
		}
	}
	return nil
}

// CurrentCA returns the current CA from its files (before the state has a manifest).
func (l *Local) CurrentCA() (pki.Issuer, error) {
	ca, _, err := l.loadCA(CACurrent)
	if err == nil && ca == nil {
		err = errors.New("signer: no ca.crt")
	}
	if err != nil {
		return nil, err
	}
	return ca, nil
}

// SyncCAs moves the CA files to the CAs of the node in the manifest (ADR-0047) and returns the current and the next
// CA (nil without one). moved has the messages of the moves for the log.
func (l *Local) SyncCAs(currentPEM, nextPEM []byte) (current, next pki.Issuer, moved []string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, pem, err := l.loadCA(CANext); err != nil {
		return nil, nil, nil, err
	} else if pem != nil && bytes.Equal(pem, currentPEM) {
		if err := l.renameCA(CANext, CACurrent); err != nil {
			return nil, nil, nil, err
		}
		moved = append(moved, "CA rotation: the next CA is the current CA now")
	}
	if _, pem, err := l.loadCA(CAProposed); err != nil {
		return nil, nil, nil, err
	} else if pem != nil && bytes.Equal(pem, nextPEM) {
		if err := l.renameCA(CAProposed, CANext); err != nil {
			return nil, nil, nil, err
		}
		moved = append(moved, "CA rotation: the manifest has the new CA; the node signs with it after the overlap")
	}
	cur, pem, err := l.loadCA(CACurrent)
	if err != nil || cur == nil || !bytes.Equal(pem, currentPEM) {
		return nil, nil, moved, errors.New("signer: ca.crt is not the CA of this node in the manifest")
	}
	nxt, pem, err := l.loadCA(CANext)
	if err != nil {
		return nil, nil, moved, err
	}
	if nxt != nil && !bytes.Equal(pem, nextPEM) {
		nxt = nil // an old next CA that the manifest does not have
	}
	if len(nextPEM) > 0 && nxt == nil {
		return nil, nil, moved, errors.New("signer: the manifest has a next CA of this node, but ca-next.key is not there")
	}
	if nxt == nil {
		return cur, nil, moved, nil // no typed nil in the interface
	}
	return cur, nxt, moved, nil
}

// ProposedCA returns the proposed CA: the one of the files when it is valid at now, else a new one (name, lifetime).
func (l *Local) ProposedCA(name string, lifetime time.Duration, now time.Time) (pki.Issuer, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	proposed, _, err := l.loadCA(CAProposed)
	if err != nil {
		return nil, err
	}
	if proposed == nil || proposed.Cert.Expired(now) {
		if proposed, err = pki.NewCA(name, lifetime, now); err != nil {
			return nil, err
		}
		if err := l.writeCA(CAProposed, proposed); err != nil {
			return nil, err
		}
	}
	return proposed, nil
}

// NextKeys returns the signers of the next node key and vote key (F11c); with create, it makes them when they are
// not there; else nil, nil.
func (l *Local) NextKeys(create bool) (node, vote sign.Signer, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n, err := l.loadKey("node-next.key")
	if err != nil {
		return nil, nil, err
	}
	v, err := l.loadKey("vote-next.key")
	if err != nil {
		return nil, nil, err
	}
	if n == nil || v == nil {
		if !create {
			return nil, nil, nil
		}
		if _, v, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, nil, err
		}
		if _, n, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, nil, err
		}
		if err := l.writeKey("vote-next.key", v); err != nil {
			return nil, nil, err
		}
		if err := l.writeKey("node-next.key", n); err != nil {
			return nil, nil, err
		}
	}
	// Before the switch, the next keys only prove that they exist (the purpose node-keys).
	return NewLimited(n, []sign.Purpose{sign.PurposeNodeKeys}), NewLimited(v, []sign.Purpose{sign.PurposeNodeKeys}), nil
}

// caByFingerprint returns the CA of the files with the fingerprint (hex), or nil.
func (l *Local) caByFingerprint(fp string) (*pki.CA, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, name := range []string{CACurrent, CANext, CAProposed} {
		ca, _, err := l.loadCA(name)
		if err != nil {
			return nil, err
		}
		if ca == nil {
			continue
		}
		if f, err := ca.Cert.Fingerprint(); err == nil && f == fp {
			return ca, nil
		}
	}
	return nil, nil
}

// SyncKeys switches to the next keys when the manifest has them (api and vote of the node), in an order that a stop
// at each step can complete: the old node key first to node-old.key. It reports whether it switched both keys (the
// node starts again with them).
func (l *Local) SyncKeys(api, vote []byte, now time.Time) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	next, err := l.loadKey("node-next.key")
	if err != nil {
		return false, err
	}
	nextVote, err := l.loadKey("vote-next.key")
	if err != nil {
		return false, err
	}
	if next != nil && bytes.Equal(api, next.Public().(ed25519.PublicKey)) {
		if err := l.writeKey("node-old.key", l.node); err != nil {
			return false, err
		}
		if err := l.f.Write("node-old.since", []byte(strconv.FormatInt(now.UnixMilli(), 10)+"\n")); err != nil {
			return false, err
		}
		if err := l.f.Rename("node-next.key", "node.key"); err != nil {
			return false, err
		}
		// A running signer process signs with the new key from now on, and shows the old identity in the overlap.
		l.prev, l.prevSince, l.node = l.node, now, next
		next = nil
	}
	if next == nil && nextVote != nil && bytes.Equal(vote, nextVote.Public().(ed25519.PublicKey)) {
		if err := l.f.Rename("vote-next.key", "vote.key"); err != nil {
			return false, err
		}
		l.vote = nextVote
		return true, nil
	}
	return false, nil
}

// String describes l for the log.
func (l *Local) String() string { return fmt.Sprintf("local keys of %x", l.NodePublic()[:4]) }

// SignIssueLine signs a line of the numbered issue log with the node key (S-01a, ADR-0052). Only the signer process
// calls it; the purpose is not one of NodePurposes, so the Sign of the socket can not make such a line.
func (l *Local) SignIssueLine(line proto.Message) (*signv1.Signed, error) {
	l.mu.Lock()
	key := l.node
	l.mu.Unlock()
	return sign.SignMessage(sign.PurposeIssueLog, line, NewLimited(key, []sign.Purpose{sign.PurposeIssueLog}))
}

// k8sPurposes are the purposes of the statements of Kubernetes tokens (S-331, S-333): not in NodePurposes, so that
// the Sign of the socket can not make them.
var k8sPurposes = []sign.Purpose{sign.PurposeK8sSession, sign.PurposeK8sEnrollment}

// signK8s signs a statement of a Kubernetes token with the node key.
func (l *Local) signK8s(p sign.Purpose, body proto.Message) (*signv1.Signed, error) {
	l.mu.Lock()
	key := l.node
	l.mu.Unlock()
	return sign.SignMessage(p, body, NewLimited(key, k8sPurposes))
}

// AttestK8s is Keys.AttestK8s without a guard: the keys of a lab or a test are in the server process.
func (l *Local) AttestK8s(r *signerv1.AttestK8SRequest) (*signv1.Signed, error) {
	return attestUnguarded(r, l.signK8s)
}

// NewLocalAttest returns AttestK8s without a guard for a node key in the server process (the tests).
func NewLocalAttest(key ed25519.PrivateKey) func(*signerv1.AttestK8SRequest) (*signv1.Signed, error) {
	return func(r *signerv1.AttestK8SRequest) (*signv1.Signed, error) {
		return attestUnguarded(r, func(p sign.Purpose, m proto.Message) (*signv1.Signed, error) {
			return sign.SignMessage(p, m, NewLimited(key, k8sPurposes))
		})
	}
}

func attestUnguarded(r *signerv1.AttestK8SRequest, signK8s func(sign.Purpose, proto.Message) (*signv1.Signed, error)) (*signv1.Signed, error) {
	switch {
	case len(r.GetSession()) > 0 && len(r.GetEnrollment()) == 0:
		m := &signv1.K8SSession{}
		if err := proto.Unmarshal(r.GetSession(), m); err != nil {
			return nil, err
		}
		return signK8s(sign.PurposeK8sSession, m)
	case len(r.GetEnrollment()) > 0 && len(r.GetSession()) == 0:
		m := &signv1.K8SEnrollment{}
		if err := proto.Unmarshal(r.GetEnrollment(), m); err != nil {
			return nil, err
		}
		return signK8s(sign.PurposeK8sEnrollment, m)
	}
	return nil, errors.New("signer: not exactly one of a session and an enrollment")
}
