package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"google.golang.org/protobuf/proto"
)

// TestServiceIDKey (plan 66 §5): through the socket, the signer signs the statement ServiceIdKey with the certificate
// of a proxy only when the entitlement that a majority of the voters signed has the Nebula key, the signing key, the
// field service and the publication. A backend verifies a header of that key with the statement and the chain. Another
// signing key, an entitlement without the signing key: the certificate without a statement. One voter: no
// certificate. The issue log has a line for each statement; the socket does not sign a statement without a
// certificate.
func TestServiceIDKey(t *testing.T) {
	dir := t.TempDir()
	keysDir := filepath.Join(dir, "keys")
	_ = os.MkdirAll(keysDir, 0o700)
	ca := newKeysDir(t, keysDir)
	// The node key of this signer is the one of the voter nod_1.
	_, nodeKey, _ := ed25519.GenerateKey(rand.Reader)
	b, _ := MarshalEd25519(nodeKey)
	if err := Plain(keysDir).Write("node.key", b); err != nil {
		t.Fatal(err)
	}
	local, err := NewLocal(Plain(keysDir), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	vs := []voter{{"nod_1", sign.NewEd25519Signer(nodeKey)}}
	for _, id := range []string{"nod_2", "nod_3"} {
		s, _, _ := sign.GenerateEd25519()
		vs = append(vs, voter{id, s})
	}
	required, fp := chain(t, true, vs...)
	if err := os.WriteFile(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(fp)), 0o644); err != nil {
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
	certPEM, _, _ := ca.MarshalPEM()
	if _, _, _, err := c.SyncCAs(certPEM, nil); err != nil {
		t.Fatal(err)
	}
	cur, err := c.CurrentCA()
	if err != nil {
		t.Fatal(err)
	}

	const service = "web.shop.prod"
	now := time.Now()
	nebula := make([]byte, 32)
	_, _ = rand.Read(nebula)
	signingPub, signingKey, _ := ed25519.GenerateKey(rand.Reader)
	entitlement := func(signing []byte, voters []voter) []*signv1.Signed {
		var out []*signv1.Signed
		for _, v := range voters {
			e := &raftv1.Entitlement{Version: 1, NetworkId: "net_1", SubjectId: "dev_1", Name: service,
				Networks: []string{"10.87.0.17/16"}, Groups: []string{"mg:service"}, NebulaPubkey: nebula,
				Operational: true, SigningPubkey: signing, K8SService: service, K8SPublicationId: "k8p_1",
				VoterId: v.id, TimeMs: now.UnixMilli(), ValidUntilMs: now.Add(time.Hour).UnixMilli()}
			s, err := sign.SignMessage(sign.PurposeEntitlement, e, v.s)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	issue := func(ents []*signv1.Signed, signing []byte) (*pki.Proof, error) {
		p := &pki.Proof{Kind: "operational", SubjectID: "dev_1", Manifests: required, Entitlements: ents,
			ServiceID: &pki.ServiceIDRequest{SigningPubkey: signing, Service: service, PublicationID: "k8p_1"}}
		_, err := cur.Issue(pki.HostCertRequest{Name: service, Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.17/16")},
			Groups: []string{"mg:service"}, PublicKey: nebula, Lifetime: time.Hour, Proof: p}, now)
		return p, err
	}

	// The statement, and a header that a backend verifies with it.
	p, err := issue(entitlement(signingPub, vs[:2]), signingPub)
	if err != nil || p.ServiceIDKey == nil {
		t.Fatalf("the statement: %v, %q", err, p.ServiceIDRefused)
	}
	st := &signv1.ServiceIdKey{}
	if err := proto.Unmarshal(p.ServiceIDKey.GetBody(), st); err != nil {
		t.Fatal(err)
	}
	if st.GetNodeId() != "nod_1" || st.GetService() != service || st.GetPublicationId() != "k8p_1" ||
		!bytes.Equal(st.GetNebulaPubkey(), nebula) || !bytes.Equal(st.GetSigningPubkey(), signingPub) ||
		st.GetNotAfterMs() <= now.UnixMilli() {
		t.Errorf("the statement: %v", st)
	}
	file, err := signed.ChainFile(required)
	if err != nil {
		t.Fatal(err)
	}
	v, err := signed.New(signed.Policy{Network: hex.EncodeToString(fp), Service: service, Chain: file})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := proto.Marshal(p.ServiceIDKey)
	w := &signed.Writer{Statement: raw, Key: signingKey}
	src := netip.MustParseAddrPort("10.0.0.5:40000")
	hdr, err := w.Header(signed.Conn{Caller: netip.MustParseAddrPort("10.87.0.5:51000"),
		Service: netip.MustParseAddrPort("10.87.0.17:443"), Src: src, Dst: netip.MustParseAddrPort("10.0.0.9:8080"),
		Time: time.Now()}, &serviceid.Identity{V: serviceid.VersionSigned, Network: hex.EncodeToString(fp),
		Service: service, Kind: serviceid.KindDevice, Device: "laptop", Login: "anna", Groups: []string{"dev"}})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := v.ReadHeader(bytes.NewReader(hdr), src); err != nil || id.Login != "anna" {
		t.Errorf("the backend: %v, %v", id, err)
	}
	logged, _ := os.ReadFile(logFile)
	if !strings.Contains(string(logged), `"kind":"serviceid-key"`) || !strings.Contains(string(logged),
		hex.EncodeToString(signingPub)) {
		t.Errorf("the issue log: %s", logged)
	}

	// Another signing key than the one of the entitlement; an entitlement without a signing key (before the gate):
	// the certificate, no statement.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		ents    []*signv1.Signed
		signing []byte
	}{
		"another signing key":       {entitlement(signingPub, vs[:2]), otherPub},
		"no signing key signed":     {entitlement(nil, vs[:2]), signingPub},
		"not an Ed25519 key (size)": {entitlement(signingPub, vs[:2]), signingPub[:16]},
	} {
		p, err := issue(c.ents, c.signing)
		if err != nil || p.ServiceIDKey != nil || !strings.Contains(p.ServiceIDRefused, "no statement") {
			t.Errorf("%s: %v, %v, %q", name, err, p.ServiceIDKey, p.ServiceIDRefused)
		}
	}
	// One voter: no certificate and no statement.
	if p, err := issue(entitlement(signingPub, vs[:1]), signingPub); err == nil || p.ServiceIDKey != nil {
		t.Errorf("one voter: %v", err)
	}
	// The statement only with a certificate: not through the socket alone, not with Sign of the node key.
	if _, err := c.SignServiceIDKey(st); err == nil {
		t.Error("the client signed a statement without a certificate")
	}
	if _, err := c.Node().Sign(sign.Message(sign.PurposeServiceIDKey, []byte("x"))); err == nil {
		t.Error("the node key of the socket signed a statement")
	}
	cancel()
	<-ready
}
