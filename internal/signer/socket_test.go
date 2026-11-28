package signer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	issued, err := cur.Issue(pki.HostCertRequest{Name: "laptop.home", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.5/16")},
		Groups: []string{"mg:member"}, PublicKey: x, Lifetime: time.Hour}, now)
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
	n, err := Import(from, store)
	if err != nil || n != 4 { // node.key, vote.key, ca.key, ca.crt
		t.Fatalf("import: %d %v", n, err)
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
	if n, err := Import(from, store); err != nil || n != 0 {
		t.Errorf("a second import: %d %v", n, err)
	}
}

func keystoreNew(dir string, wrap []byte) (Files, error) { return keystore.New(dir, wrap) }
