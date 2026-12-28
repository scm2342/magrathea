package signer

import (
	"bytes"
	"connectrpc.com/connect"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
)

// newKeysDir makes the key files of a node in dir (node.key, vote.key, ca.*).
func newKeysDir(t *testing.T, dir string) *pki.CA {
	t.Helper()
	_, nk, _ := ed25519.GenerateKey(rand.Reader)
	_, vk, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := pki.NewCA("n1", 365*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := Plain(dir)
	for name, k := range map[string]ed25519.PrivateKey{"node.key": nk, "vote.key": vk} {
		b, _ := MarshalEd25519(k)
		if err := p.Write(name, b); err != nil {
			t.Fatal(err)
		}
	}
	certPEM, keyPEM, _ := ca.MarshalPEM()
	_ = p.Write("ca.key", keyPEM)
	_ = p.Write("ca.crt", certPEM)
	return ca
}

// TestSocket (F12 of plan 30, ADR-0049): the client of the socket does what Local does; the signer refuses
// other purposes, and it writes each certificate into its issue log.
func TestSocket(t *testing.T) {
	// A fixed clock of the signer: the test issues "the same certificate" twice and expects the same line; with the
	// real clock, a new second between the two gave another certificate (a flaky test, 2026-12-01 and 2026-12-02).
	fixed := time.Now()
	clock = func() time.Time { return fixed }
	t.Cleanup(func() { clock = time.Now })
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	_ = os.MkdirAll(keysDir, 0o700)
	ca := newKeysDir(t, keysDir)
	local, err := NewLocal(Plain(keysDir), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sock := filepath.Join(dir, "signer.sock")
	logFile := filepath.Join(dir, "issued.log")
	ready := make(chan error, 1)
	go func() { ready <- Serve(ctx, sock, local, logFile, func() {}) }()
	var c *Client
	for i := 0; ; i++ {
		if c, err = Dial(ctx, sock); err == nil || i > 100 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	var _ Keys = c
	var _ Keys = local
	// The signatures of the node key and the vote key, and the refusal of other purposes.
	msg := sign.Message(sign.PurposeRaftCommand, []byte("x"))
	sig, err := c.Node().Sign(msg)
	if err != nil || !ed25519.Verify(local.NodePublic(), msg, sig) {
		t.Fatalf("node signature: %v", err)
	}
	if _, err := c.Node().Sign(sign.Message(sign.PurposeChangeSet, []byte("x"))); err == nil {
		t.Error("the node key signed a change set")
	}
	if _, err := c.Vote().Sign(msg); err == nil {
		t.Error("the vote key signed a command")
	}
	// TLS: a chain of the remote identity is verified with the pin of the node key.
	pin, _ := tlspin.Pin(local.NodePublic())
	id := &tlspin.Identity{Keys: c.CertKeys(), Name: "nod_1"}
	if _, err := id.Legacy(); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	leaf, err := c.CertKeys().Leaf(pub, "nod_1", now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// S-09: a window that does not start near the time of the signer.
	for _, nb := range []time.Duration{-3 * time.Hour, time.Hour} {
		if _, err := c.CertKeys().Leaf(pub, "nod_1", now.Add(nb), now.Add(nb+24*time.Hour)); err == nil {
			t.Errorf("a TLS leaf from now%+v", nb)
		}
	}
	self, _ := c.CertKeys().Self("nod_1", now)
	if err := tlspin.VerifyChain([][]byte{leaf, self.Certificate[0]}, [][]byte{pin}, now); err != nil {
		t.Errorf("remote chain: %v", err)
	}
	// A certificate of the CA, in the issue log.
	cur, err := c.CurrentCA()
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, _ := ca.MarshalPEM()
	current, next, _, err := c.SyncCAs(certPEM, nil)
	if err != nil || current == nil || next != nil {
		t.Fatalf("sync: %v %v %v", current, next, err)
	}
	x := make([]byte, 32)
	_, _ = rand.Read(x)
	first := pki.HostCertRequest{Name: "laptop.home", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")},
		Groups: []string{"mg:member"}, PublicKey: x, Lifetime: time.Hour}
	// S-08: without the network fingerprint, the signer refuses (no legacy mode).
	if _, err := cur.Issue(first, now); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("without a fingerprint: %v", err)
	}
	s0, _, _ := sign.GenerateEd25519()
	plain, fp0 := chain(t, false, voter{"nod_1", s0})
	if err := os.WriteFile(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(fp0)), 0o644); err != nil {
		t.Fatal(err)
	}
	first.Proof = &pki.Proof{Kind: "operational", SubjectID: "dev_1", Manifests: plain}
	issued, err := cur.Issue(first, now)
	if err != nil {
		t.Fatal(err)
	}
	if fp, _ := ca.Cert.Fingerprint(); issued.Issuer() != fp {
		t.Error("not issued by the CA")
	}
	logged, _ := os.ReadFile(logFile)
	if !strings.Contains(string(logged), "laptop.home") {
		t.Errorf("issue log: %q", logged)
	}
	// ADR-0052: with the fingerprint and a manifest that requires the entitlements, the signer refuses a certificate
	// without the signatures of a majority of the voters, through the socket too.
	var vs []voter
	for _, id := range []string{"nod_1", "nod_2", "nod_3"} {
		s, _, _ := sign.GenerateEd25519()
		vs = append(vs, voter{id, s})
	}
	required, fp := chain(t, true, vs...)
	if err := os.WriteFile(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(fp)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, chainFile)); err != nil { // the chain of the other network (S-595)
		t.Fatal(err)
	}
	req := pki.HostCertRequest{Name: "laptop.home", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")},
		Groups: []string{"mg:member"}, PublicKey: x, Lifetime: time.Hour,
		Proof: &pki.Proof{Kind: "operational", SubjectID: "dev_1", Manifests: required}}
	if _, err := cur.Issue(req, now); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("without an entitlement: %v", err)
	}
	for _, v := range vs[:2] {
		e := &raftv1.Entitlement{Version: 1, NetworkId: "net_1", SubjectId: "dev_1", Name: "laptop.home",
			Networks: []string{"10.87.0.5/16"}, Groups: []string{"mg:member"}, NebulaPubkey: x, Operational: true,
			VoterId: v.id, TimeMs: now.UnixMilli(), ValidUntilMs: now.Add(time.Hour).UnixMilli()}
		s, err := sign.SignMessage(sign.PurposeEntitlement, e, v.s)
		if err != nil {
			t.Fatal(err)
		}
		req.Proof.Entitlements = append(req.Proof.Entitlements, s)
	}
	if _, err := cur.Issue(req, now); err != nil {
		t.Fatalf("with the entitlement of 2 of 3 voters: %v", err)
	}
	// S-01a: the numbered line of the issue log, signed by the node key. The same certificate as the first (the same
	// second): the same line, number 1; the refused request did not take a number. Another certificate: number 2. The
	// socket does not sign such a line.
	seq := func() uint64 {
		t.Helper()
		line := &raftv1.IssueLine{}
		if req.Proof.Line == nil || proto.Unmarshal(req.Proof.Line.GetBody(), line) != nil {
			t.Fatalf("the issue line: %v", req.Proof.Line)
		}
		return line.GetSeq()
	}
	if n := seq(); n != 1 {
		t.Errorf("the line of the same certificate: %d", n)
	}
	// Another certificate (another lifetime; S-09: the time is the clock of the signer, not of the request).
	req.Lifetime = 2 * time.Hour
	if _, err := cur.Issue(req, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n := seq(); n != 2 {
		t.Errorf("the line of another certificate: %d", n)
	}
	if err := sign.VerifyAll(sign.PurposeIssueLog, req.Proof.Line, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: local.NodePublic()}); err != nil {
		t.Errorf("the signature of the line: %v", err)
	}
	if _, err := c.Node().Sign(sign.Message(sign.PurposeIssueLog, []byte("x"))); err == nil {
		t.Error("the socket signed an issue line")
	}
	// The next keys of a rotation.
	n, v, err := c.NextKeys(true)
	if err != nil || n == nil || v == nil {
		t.Fatalf("next keys: %v", err)
	}
	if _, err := n.Sign(sign.Message(sign.PurposeNodeKeys, []byte("proof"))); err != nil {
		t.Errorf("proof of the next node key: %v", err)
	}
	if _, err := n.Sign(sign.Message(sign.PurposeRaftCommand, []byte("x"))); err == nil {
		t.Error("the next node key signed a command before the switch")
	}
	cancel()
	<-ready
}

// TestImport (ADR-0049): the key files of a node move into the encrypted store of the signer; the plain files go,
// the other files of the node (nebula.key, node-cert.pb) stay.
func TestImport(t *testing.T) {
	from := t.TempDir()
	newKeysDir(t, from)
	_ = os.WriteFile(filepath.Join(from, "nebula.key"), []byte("nebula"), 0o640)
	to := t.TempDir()
	wrap := make([]byte, 32)
	_, _ = rand.Read(wrap)
	store, err := keystoreNew(to, wrap)
	if err != nil {
		t.Fatal(err)
	}
	n, ignored, err := Import(from, store)
	if err != nil || n != 4 || len(ignored) != 0 { // node.key, vote.key, ca.key, ca.crt
		t.Fatalf("import: %d %v %v", n, ignored, err)
	}
	for _, f := range []string{"node.key", "vote.key", "ca.key", "ca.crt"} {
		if _, err := os.Stat(filepath.Join(from, f)); err == nil {
			t.Errorf("%s is still in the key directory of the node", f)
		}
	}
	if _, err := os.Stat(filepath.Join(from, "nebula.key")); err != nil {
		t.Error("nebula.key went")
	}
	if _, err := NewLocal(store, time.Now()); err != nil {
		t.Fatalf("the imported keys: %v", err)
	}
	if n, _, err := Import(from, store); err != nil || n != 0 {
		t.Errorf("a second import: %d %v", n, err)
	}
}

func keystoreNew(dir string, wrap []byte) (Files, error) { return keystore.New(dir, wrap) }

// TestSyncKeysInMemory (F11c with the signer process, ADR-0049): after the switch, a running signer signs with the
// new keys and shows the old identity in the TLS overlap, without a start again.
func TestSyncKeysInMemory(t *testing.T) {
	dir := t.TempDir()
	newKeysDir(t, dir)
	l, err := NewLocal(Plain(dir), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	old := l.NodePublic()
	n, v, err := l.NextKeys(true)
	if err != nil {
		t.Fatal(err)
	}
	switched, err := l.SyncKeys(n.Public().Key, v.Public().Key, time.Now())
	if err != nil || !switched {
		t.Fatalf("switch: %v %v", switched, err)
	}
	if !bytes.Equal(l.Node().Public().Key, n.Public().Key) || !bytes.Equal(l.Vote().Public().Key, v.Public().Key) {
		t.Fatal("the running signer still has the old keys")
	}
	if _, err := l.Node().Sign(sign.Message(sign.PurposeRaftCommand, []byte("x"))); err != nil {
		t.Errorf("the new node key does not sign commands: %v", err)
	}
	cross, prev, err := l.CertKeys().Cross("n", time.Now())
	if err != nil || cross == nil || prev == nil {
		t.Fatalf("no TLS overlap after the switch: %v", err)
	}
	oldPin, _ := tlspin.Pin(old)
	self, _ := l.CertKeys().Self("n", time.Now())
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	leaf, _ := l.CertKeys().Leaf(pub, "n", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	_ = self
	if err := tlspin.VerifyChain([][]byte{leaf, cross, prev}, [][]byte{oldPin}, time.Now()); err != nil {
		t.Errorf("the old pin: %v", err)
	}
}

// TestImportIntoSignerWithKeys (S-24, SR-2026-12-02): the import at the start of the signer does not take key files
// of the server directory into a signer that has keys: a compromised server process can not plant the next keys.
func TestImportIntoSignerWithKeys(t *testing.T) {
	from := t.TempDir()
	newKeysDir(t, from)
	to := t.TempDir()
	wrap := make([]byte, 32)
	_, _ = rand.Read(wrap)
	store, err := keystoreNew(to, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Import(from, store); err != nil {
		t.Fatal(err)
	}
	before, err := store.Read("node.key")
	if err != nil {
		t.Fatal(err)
	}
	planted := t.TempDir()
	newKeysDir(t, planted) // other keys
	if err := os.Rename(filepath.Join(planted, "node.key"), filepath.Join(from, "node-next.key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(planted, "vote.key"), filepath.Join(from, "node.key")); err != nil {
		t.Fatal(err)
	}
	n, ignored, err := Import(from, store)
	if err != nil || n != 0 || strings.Join(ignored, " ") != "node.key node-next.key" {
		t.Fatalf("the import into a signer with keys: %d %v %v", n, ignored, err)
	}
	if store.Exists("node-next.key") {
		t.Error("the planted node-next.key is in the signer")
	}
	if after, err := store.Read("node.key"); err != nil || string(after) != string(before) {
		t.Errorf("node.key of the signer changed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(from, "node-next.key")); err != nil {
		t.Errorf("the ignored file is gone: %v", err)
	}
}
