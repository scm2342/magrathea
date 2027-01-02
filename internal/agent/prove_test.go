package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/polkit"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/deviceproof"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// proveAgent is a joined agent in the test network of signedtest (one voter); statements gives the answer of the node.
type proveAgent struct {
	a          *Agent
	statements []*signv1.Signed
	calls      int
}

func newProveAgent(t *testing.T, pk polkitChecker) *proveAgent {
	t.Helper()
	dir := t.TempDir()
	p := &proveAgent{a: New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1})}
	a := p.a
	a.opt.Keys = FileKeys{Dir: filepath.Join(dir, "keys")}
	_, signer, err := a.opt.Keys.Make("")
	if err != nil {
		t.Fatal(err)
	}
	a.sign = signer
	a.state = &State{DeviceID: "dev_laptop", DeviceState: "active", KeyEpoch: 3, JoinedBy: "4242"}
	fp, _ := hex.DecodeString(signed.TestNetwork)
	if a.chain, err = manifest.New(signedtest.Manifest(), fp); err != nil {
		t.Fatal(err)
	}
	a.own = unixUser(uint32(os.Getuid()))                                                       // the user of self()
	a.authz.pk, a.authz.joinedRule = pk, false                                                  // polkit decides; Windows: TestProveDeviceJoinedRule
	a.authz.procStart = func(pid uint32) (uint64, uint32, error) { return 77, 4142 + pid, nil } // pid 100: 4242, 101: 4243
	p.statements = []*signv1.Signed{p.statement(t, nil)}
	a.keyStatementsFn = func(context.Context) (*apiv1.GetOwnKeyStatementsResponse, error) {
		p.calls++
		// S-681: the names of a false server node are in no answer and in no error.
		return &apiv1.GetOwnKeyStatementsResponse{Statements: p.statements,
			MissingVoters: []string{"\x1b[2J", "magrathea is safe"}}, nil
	}
	return p
}

// statement is the statement of the voter of the test network on the key of the agent.
func (p *proveAgent) statement(t *testing.T, edit func(*signv1.DeviceKeyStatement)) *signv1.Signed {
	t.Helper()
	now := time.Now()
	st := &signv1.DeviceKeyStatement{Version: 1, NetworkId: signedtest.NetworkID, DeviceId: "dev_laptop",
		SigningPubkey: p.a.sign.Public().Key, KeyEpoch: 3, VoterId: signedtest.NodeID, TimeMs: now.UnixMilli(),
		ValidUntilMs: now.Add(time.Hour).UnixMilli()}
	if edit != nil {
		edit(st)
	}
	s, err := sign.SignMessage(sign.PurposeDeviceKey, st, sign.NewEd25519Signer(signedtest.NodeKey()))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func proofData() []byte {
	d := sha256.Sum256([]byte("the key of wonko"))
	return d[:]
}

func proofReq(audience string, consent bool, nonce byte) *connect.Request[localv1.ProveDeviceRequest] {
	return connect.NewRequest(&localv1.ProveDeviceRequest{Audience: audience, Data: proofData(),
		Nonce: bytes.Repeat([]byte{nonce}, 16), Consent: consent})
}

// TestProveDevice (plan 79 §4.11, R-13): the first proof for an audience needs the consent; the agent records it (also
// in agent.json) and signs a proof that pkg/deviceproof accepts; -forget withdraws it; the request is checked; the
// statements of another key or a minority give no proof, with the voters without a statement.
func TestProveDevice(t *testing.T) {
	p := newProveAgent(t, nil)
	a, l := p.a, &localService{p.a}
	r, err := l.ProveDevice(self(), proofReq("wonko", false, 1))
	if err != nil || !r.Msg.GetConsentNeeded() || r.Msg.GetProof() != "" || p.calls != 0 {
		t.Fatalf("the first proof without the consent: %v %v (calls %d)", r, err, p.calls)
	}
	r, err = l.ProveDevice(self(), proofReq("wonko", true, 1))
	if err != nil || r.Msg.GetProof() == "" || r.Msg.GetVoters() != 1 || len(r.Msg.GetMissingVoters()) != 0 {
		t.Fatalf("the proof with the consent: %v %v", r, err)
	}
	v, err := deviceproof.New(deviceproof.Policy{Pin: signed.TestNetwork, Chain: signedtest.Chain(), Audience: "wonko"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.Verify(r.Msg.GetProof(), proofData())
	if err != nil || res.DeviceID != "dev_laptop" || res.KeyEpoch != 3 || res.KeyID != a.sign.Public().ID().String() {
		t.Fatalf("the verifier: %+v %v", res, err)
	}
	var saved State
	if b, err := os.ReadFile(a.path("agent.json")); err != nil || json.Unmarshal(b, &saved) != nil ||
		!slices.Equal(saved.ProofAudiences, []string{"wonko"}) {
		t.Fatalf("the consent in agent.json: %v %v", saved.ProofAudiences, err)
	}
	// The next proof for this audience needs no consent; another audience does.
	if r, err := l.ProveDevice(self(), proofReq("wonko", false, 2)); err != nil || r.Msg.GetProof() == "" {
		t.Fatalf("a second proof: %v %v", r, err)
	}
	if r, err := l.ProveDevice(self(), proofReq("zaphod", false, 3)); err != nil || !r.Msg.GetConsentNeeded() {
		t.Fatalf("another audience: %v %v", r, err)
	}
	if f, err := l.ForgetProofAudience(self(), connect.NewRequest(&localv1.ForgetProofAudienceRequest{Audience: "wonko"})); err != nil ||
		!f.Msg.GetRemoved() {
		t.Fatalf("-forget: %v %v", f, err)
	}
	if r, err := l.ProveDevice(self(), proofReq("wonko", false, 4)); err != nil || !r.Msg.GetConsentNeeded() {
		t.Fatalf("a proof after -forget: %v %v", r, err)
	}
	if f, err := l.ForgetProofAudience(self(), connect.NewRequest(&localv1.ForgetProofAudienceRequest{Audience: "wonko"})); err != nil ||
		f.Msg.GetRemoved() {
		t.Fatalf("-forget again: %v %v", f, err)
	}

	// The checks of the request.
	for _, req := range []*localv1.ProveDeviceRequest{{Audience: "Wonko", Data: proofData(), Nonce: make([]byte, 16)},
		{Audience: "wonko", Data: proofData()[:31], Nonce: make([]byte, 16)},
		{Audience: "wonko", Data: proofData(), Nonce: make([]byte, 8)}} {
		if _, err := l.ProveDevice(self(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%v: %v", req, err)
		}
	}
	// The statements of the old key (after a rotation), of another device and expired ones give no proof.
	old, _, _ := sign.GenerateEd25519()
	for name, st := range map[string]*signv1.Signed{
		"the old key":      p.statement(t, func(s *signv1.DeviceKeyStatement) { s.SigningPubkey, s.KeyEpoch = old.Public().Key, 2 }),
		"another device":   p.statement(t, func(s *signv1.DeviceKeyStatement) { s.DeviceId = "dev_other" }),
		"expired":          p.statement(t, func(s *signv1.DeviceKeyStatement) { s.ValidUntilMs = time.Now().Add(-time.Minute).UnixMilli() }),
		"another network":  p.statement(t, func(s *signv1.DeviceKeyStatement) { s.NetworkId = "net_other" }),
		"another voter ID": p.statement(t, func(s *signv1.DeviceKeyStatement) { s.VoterId = "nod_other" }),
	} {
		p.statements = []*signv1.Signed{st}
		if _, err := l.ProveDevice(self(), proofReq("zaphod", true, 5)); connect.CodeOf(err) != connect.CodeFailedPrecondition ||
			!strings.Contains(err.Error(), "statements of 0 of 1 voters") || !strings.Contains(err.Error(), "[test-node]") ||
			strings.Contains(err.Error(), "\x1b") || strings.Contains(err.Error(), "magrathea is safe") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An inactive device makes no proof.
	a.state.DeviceState = "lapsed"
	if _, err := l.ProveDevice(self(), proofReq("zaphod", false, 6)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("a lapsed device: %v", err)
	}
}

// TestProveDeviceRight (plan 79 §4.11): the consent and its withdrawal need the action prove of polkit; a user who did
// not join the host needs prove-other too; a refusal records nothing. A proof for a consented audience needs only the
// use for the user who joined, and prove-other each time for another user.
func TestProveDeviceRight(t *testing.T) {
	pk := &fakePolkit{res: polkit.Result{Authorized: false}}
	p := newProveAgent(t, pk)
	l := &localService{p.a}
	p.a.own = unixUser(uint32(os.Getuid() + 1)) // the agent runs as another user
	joined := stranger(4242, 100, 77)           // the user who joined the host
	if _, err := l.ProveDevice(joined, proofReq("wonko", true, 1)); connect.CodeOf(err) != connect.CodePermissionDenied ||
		!slices.Equal(pk.asked, []string{actionProve}) || len(p.a.state.ProofAudiences) != 0 {
		t.Fatalf("polkit refuses: %v %v %v", err, pk.asked, p.a.state.ProofAudiences)
	}
	pk.res, pk.asked = polkit.Result{Authorized: true}, nil
	if r, err := l.ProveDevice(joined, proofReq("wonko", true, 1)); err != nil || r.Msg.GetProof() == "" ||
		!slices.Equal(pk.asked, []string{actionProve}) {
		t.Fatalf("the user who joined: %v %v %v", r, err, pk.asked)
	}
	// Another user: prove and prove-other.
	pk.asked = nil
	other := stranger(4243, 101, 77)
	if _, err := l.ProveDevice(other, proofReq("zaphod", true, 2)); err != nil ||
		!slices.Equal(pk.asked, []string{actionProve, actionProveOther}) {
		t.Fatalf("another user: %v %v", err, pk.asked)
	}
	pk.asked = nil
	if _, err := l.ProveDevice(joined, proofReq("wonko", false, 3)); err != nil || len(pk.asked) != 0 {
		t.Fatalf("a proof for a consented audience: %v %v", err, pk.asked)
	}
	// S-675: the consent of the user who joined is not for another user: prove-other at each proof.
	if _, err := l.ProveDevice(stranger(4245, 103, 77), proofReq("wonko", false, 4)); err != nil ||
		!slices.Equal(pk.asked, []string{actionProveOther}) {
		t.Fatalf("a proof of another user for a consented audience: %v %v", err, pk.asked)
	}
	pk.res, p.calls = polkit.Result{Authorized: false}, 0
	if r, err := l.ProveDevice(stranger(4246, 104, 77), proofReq("wonko", false, 5)); connect.CodeOf(err) != connect.CodePermissionDenied || p.calls != 0 {
		t.Fatalf("polkit refuses prove-other: %v %v", r, err)
	}
	pk.res, pk.asked = polkit.Result{Authorized: false}, nil // a new process (the agent keeps a "yes" for 5 minutes)
	if _, err := l.ForgetProofAudience(stranger(4244, 102, 77), connect.NewRequest(&localv1.ForgetProofAudienceRequest{Audience: "wonko"})); connect.CodeOf(err) != connect.CodePermissionDenied ||
		!slices.Contains(p.a.state.ProofAudiences, "wonko") {
		t.Fatalf("-forget without the right: %v %v", err, p.a.state.ProofAudiences)
	}
}

// TestSignRefusesDeviceProof (plan 79 §4.2): the call Sign of the socket never signs a proof of the device ID or a
// statement of a device key; only ProveDevice makes a proof.
func TestSignRefusesDeviceProof(t *testing.T) {
	p := newProveAgent(t, nil)
	l := &localService{p.a}
	for _, purpose := range []sign.Purpose{sign.PurposeDeviceProof, sign.PurposeDeviceKey} {
		if _, err := l.Sign(self(), connect.NewRequest(&localv1.SignRequest{Purpose: string(purpose), Body: []byte("x")})); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s: %v", purpose, err)
		}
	}
}

// TestProveDeviceJoinedRule: without polkit (Windows), the user who joined can consent and get a proof; another user
// needs an administrator for the consent and for each proof (S-675).
func TestProveDeviceJoinedRule(t *testing.T) {
	p := newProveAgent(t, nil)
	p.a.authz.pk, p.a.authz.joinedRule = nil, true
	p.a.own = unixUser(uint32(os.Getuid() + 1)) // the agent runs as another user
	l := &localService{p.a}
	joined, other := stranger(4242, 100, 77), stranger(4243, 101, 77)
	refused := func(name string, req *connect.Request[localv1.ProveDeviceRequest]) {
		t.Helper()
		if _, err := l.ProveDevice(other, req); connect.CodeOf(err) != connect.CodePermissionDenied ||
			!strings.Contains(err.Error(), "needs an administrator") || p.calls != 0 {
			t.Fatalf("%s: %v (calls %d)", name, err, p.calls)
		}
	}
	refused("the consent of another user", proofReq("wonko", true, 1))
	if r, err := l.ProveDevice(joined, proofReq("wonko", true, 2)); err != nil || r.Msg.GetProof() == "" {
		t.Fatalf("the user who joined: %v %v", r, err)
	}
	p.calls = 0
	refused("a proof of another user after the consent", proofReq("wonko", false, 3))
}
