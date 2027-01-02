package deviceproof_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/deviceproof"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

const (
	netID    = "net_deviceproof_test"
	deviceID = "dev_laptop"
	audience = "wonko"
)

// voter is a server node of the test network.
type voter struct {
	id         string
	node, vote ed25519.PrivateKey
}

func newVoter(id string) voter {
	_, n, _ := ed25519.GenerateKey(rand.Reader)
	_, v, _ := ed25519.GenerateKey(rand.Reader)
	return voter{id: id, node: n, vote: v}
}

func (v voter) manifestNode() *signv1.ManifestNode {
	return &signv1.ManifestNode{Id: v.id, Name: v.id, Role: signv1.ManifestNode_ROLE_VOTER,
		ApiPubkey: v.node.Public().(ed25519.PublicKey), VotePubkey: v.vote.Public().(ed25519.PublicKey)}
}

// network is a test network: version 1 with the voters n1, n2, n3; version 2 replaces n3 with n4.
type network struct {
	voters map[string]voter
	v1, v2 []byte // the chain files
	pin    string
}

func newNetwork(t testing.TB) *network {
	t.Helper()
	n := &network{voters: map[string]voter{}}
	for _, id := range []string{"n1", "n2", "n3", "n4"} {
		n.voters[id] = newVoter(id)
	}
	m1 := &signv1.Manifest{VersionFormat: 1, NetworkId: netID, CreatedMs: 1, Nodes: []*signv1.ManifestNode{
		n.voters["n1"].manifestNode(), n.voters["n2"].manifestNode(), n.voters["n3"].manifestNode()}}
	body, err := manifest.First(m1)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(n.voters["n1"].vote),
		sign.NewEd25519Signer(n.voters["n2"].vote))
	if err != nil {
		t.Fatal(err)
	}
	c, err := manifest.New(s1, manifest.Fingerprint(s1))
	if err != nil {
		t.Fatal(err)
	}
	m2 := &signv1.Manifest{VersionFormat: 1, NetworkId: netID, CreatedMs: 2, Nodes: []*signv1.ManifestNode{
		n.voters["n1"].manifestNode(), n.voters["n2"].manifestNode(), n.voters["n4"].manifestNode()}}
	body2, err := c.Next(m2)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := sign.Sign(sign.PurposeManifest, body2, sign.NewEd25519Signer(n.voters["n1"].vote),
		sign.NewEd25519Signer(n.voters["n2"].vote))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Append(s2); err != nil {
		t.Fatal(err)
	}
	n.pin = hex.EncodeToString(manifest.Fingerprint(s1))
	if n.v1, err = signed.ChainFile([]*signv1.Signed{s1}); err != nil {
		t.Fatal(err)
	}
	if n.v2, err = signed.ChainFile([]*signv1.Signed{s1, s2}); err != nil {
		t.Fatal(err)
	}
	return n
}

// statement is the statement of the voter on the key of the device.
func (n *network) statement(t testing.TB, voterID string, mod func(*signv1.DeviceKeyStatement), key []byte, epoch uint64,
	now time.Time) *signv1.Signed {
	t.Helper()
	st := &signv1.DeviceKeyStatement{Version: 1, NetworkId: netID, DeviceId: deviceID, SigningPubkey: key, KeyEpoch: epoch,
		VoterId: voterID, TimeMs: now.Add(-time.Hour).UnixMilli(), ValidUntilMs: now.Add(24 * time.Hour).UnixMilli()}
	if mod != nil {
		mod(st)
	}
	s, err := sign.SignMessage(sign.PurposeDeviceKey, st, sign.NewEd25519Signer(n.voters[voterID].vote))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func data(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

// proofCase is the input of one proof.
type proofCase struct {
	signer     sign.Signer
	body       func(*signv1.DeviceProofBody)
	statements []*signv1.Signed
	purpose    sign.Purpose // default device-proof
}

func (n *network) proof(t testing.TB, c proofCase, now time.Time, nonce []byte) string {
	t.Helper()
	b := &signv1.DeviceProofBody{Version: 1, NetworkId: netID, DeviceId: deviceID, KeyEpoch: 2, Audience: audience,
		Data: data("the key of wonko"), Nonce: nonce, TimeMs: now.UnixMilli()}
	if c.body != nil {
		c.body(b)
	}
	if c.purpose == "" {
		text, err := deviceproof.Make(c.signer, b, c.statements)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	sb, err := sign.SignMessage(c.purpose, b, c.signer)
	if err != nil {
		t.Fatal(err)
	}
	text, err := deviceproof.Encode(&signv1.DeviceProof{Body: sb, KeyStatements: c.statements})
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func nonce(i int) []byte { return bytes.Repeat([]byte{byte(i + 1)}, 16) }

// TestVerify (plan 79 §4.11, R-14): a valid proof gives the device; each invalid proof gives its reason and records
// no nonce.
func TestVerify(t *testing.T) {
	n := newNetwork(t)
	clk := &clock{t: time.Now()}
	now := clk.t
	dev, _, _ := sign.GenerateEd25519()
	old, _, _ := sign.GenerateEd25519()
	key := dev.Public().Key
	st := func(id string) *signv1.Signed { return n.statement(t, id, nil, key, 2, now) }
	good := []*signv1.Signed{st("n1"), st("n2")}
	cases := []struct {
		name   string
		c      proofCase
		data   []byte
		reason deviceproof.Reason
	}{
		{"valid", proofCase{signer: dev, statements: good}, nil, ""},
		{"all voters", proofCase{signer: dev, statements: []*signv1.Signed{st("n1"), st("n2"), st("n4")}}, nil, ""},
		{"another audience", proofCase{signer: dev, statements: good,
			body: func(b *signv1.DeviceProofBody) { b.Audience = "zaphod" }}, nil, deviceproof.ReasonWrongAudience},
		{"another data", proofCase{signer: dev, statements: good}, data("another key"), deviceproof.ReasonWrongData},
		{"old", proofCase{signer: dev, statements: good,
			body: func(b *signv1.DeviceProofBody) { b.TimeMs = now.Add(-6 * time.Minute).UnixMilli() }}, nil, deviceproof.ReasonOld},
		{"future", proofCase{signer: dev, statements: good,
			body: func(b *signv1.DeviceProofBody) { b.TimeMs = now.Add(2 * time.Minute).UnixMilli() }}, nil, deviceproof.ReasonFuture},
		{"a minority of the voters", proofCase{signer: dev, statements: []*signv1.Signed{st("n1")}}, nil,
			deviceproof.ReasonNoMajority},
		{"the same voter two times", proofCase{signer: dev, statements: []*signv1.Signed{st("n1"), st("n1")}}, nil,
			deviceproof.ReasonNoMajority},
		{"a voter of an older manifest", proofCase{signer: dev, statements: []*signv1.Signed{st("n1"), st("n3")}}, nil,
			deviceproof.ReasonNoMajority},
		// One voter signs a second statement with the voter ID of another voter: it counts one time.
		{"a statement with the voter ID of another voter", proofCase{signer: dev, statements: []*signv1.Signed{st("n1"),
			n.statement(t, "n1", func(s *signv1.DeviceKeyStatement) { s.VoterId = "n2" }, key, 2, now)}}, nil,
			deviceproof.ReasonNoMajority},
		{"an expired statement", proofCase{signer: dev, statements: []*signv1.Signed{st("n1"),
			n.statement(t, "n2", func(s *signv1.DeviceKeyStatement) { s.ValidUntilMs = now.Add(-time.Second).UnixMilli() }, key, 2, now)}},
			nil, deviceproof.ReasonNoMajority},
		{"a statement of another device", proofCase{signer: dev, statements: []*signv1.Signed{st("n1"),
			n.statement(t, "n2", func(s *signv1.DeviceKeyStatement) { s.DeviceId = "dev_other" }, key, 2, now)}}, nil,
			deviceproof.ReasonNoMajority},
		{"a statement of another key epoch", proofCase{signer: dev, statements: []*signv1.Signed{st("n1"),
			n.statement(t, "n2", nil, key, 1, now)}}, nil, deviceproof.ReasonNoMajority},
		{"a statement of another purpose", proofCase{signer: dev, statements: []*signv1.Signed{st("n1"), func() *signv1.Signed {
			s, _ := sign.SignMessage(sign.PurposeEntitlement, &signv1.DeviceKeyStatement{Version: 1, NetworkId: netID,
				DeviceId: deviceID, SigningPubkey: key, KeyEpoch: 2, VoterId: "n2", TimeMs: now.UnixMilli(),
				ValidUntilMs: now.Add(time.Hour).UnixMilli()}, sign.NewEd25519Signer(n.voters["n2"].vote))
			return s
		}()}}, nil, deviceproof.ReasonNoMajority},
		{"the old key after a rotation", proofCase{signer: old, statements: good}, nil, deviceproof.ReasonBadSignature},
		{"the statements of the old key", proofCase{signer: dev, statements: []*signv1.Signed{
			n.statement(t, "n1", nil, old.Public().Key, 1, now), n.statement(t, "n2", nil, old.Public().Key, 1, now)},
			body: func(b *signv1.DeviceProofBody) { b.KeyEpoch = 1 }}, nil, deviceproof.ReasonBadSignature},
		{"another device ID in the body", proofCase{signer: dev, statements: good,
			body: func(b *signv1.DeviceProofBody) { b.DeviceId = "dev_other" }}, nil, deviceproof.ReasonNoMajority},
		{"another purpose of the body", proofCase{signer: dev, statements: good, purpose: sign.PurposeRotate}, nil,
			deviceproof.ReasonBadSignature},
		{"another network in the body", proofCase{signer: dev, statements: good,
			body: func(b *signv1.DeviceProofBody) { b.NetworkId = "net_other" }}, nil, deviceproof.ReasonWrongNetwork},
		{"statements of another network", proofCase{signer: dev, statements: []*signv1.Signed{
			n.statement(t, "n1", func(s *signv1.DeviceKeyStatement) { s.NetworkId = "net_other" }, key, 2, now),
			n.statement(t, "n2", func(s *signv1.DeviceKeyStatement) { s.NetworkId = "net_other" }, key, 2, now)}}, nil,
			deviceproof.ReasonWrongNetwork},
		{"a short nonce", proofCase{signer: dev, statements: good,
			body: func(b *signv1.DeviceProofBody) { b.Nonce = b.Nonce[:8] }}, nil, deviceproof.ReasonBadFormat},
		{"a newer version", proofCase{signer: dev, statements: good,
			body: func(b *signv1.DeviceProofBody) { b.Version = 2 }}, nil, deviceproof.ReasonOldReader},
	}
	reasons := map[deviceproof.Reason]bool{}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := deviceproof.New(deviceproof.Policy{Pin: n.pin, Chain: n.v2, Audience: audience, Now: clk.now})
			if err != nil {
				t.Fatal(err)
			}
			text := n.proof(t, c.c, now, nonce(i))
			d := c.data
			if d == nil {
				d = data("the key of wonko")
			}
			res, err := v.Verify(text, d)
			reasons[c.reason] = true
			if got := deviceproof.ReasonOf(err); got != c.reason {
				t.Fatalf("the reason %q (%v), want %q", got, err, c.reason)
			}
			if c.reason != "" {
				if res != nil {
					t.Fatalf("a result with the error: %+v", res)
				}
				// A refused proof does not use its nonce: a valid proof with it passes.
				ok := n.proof(t, proofCase{signer: dev, statements: good}, now, nonce(i))
				if _, err := v.Verify(ok, data("the key of wonko")); err != nil {
					t.Fatalf("a valid proof with the nonce of a refused proof: %v", err)
				}
				return
			}
			if res.DeviceID != deviceID || res.NetworkID != netID || res.KeyEpoch != 2 || res.KeyID != dev.Public().ID().String() ||
				!res.Time.Equal(time.UnixMilli(now.UnixMilli())) || len(res.Voters) < 2 {
				t.Fatalf("the result %+v", res)
			}
			// The same nonce a second time: a replay.
			if _, err := v.Verify(text, d); deviceproof.ReasonOf(err) != deviceproof.ReasonReplay {
				t.Fatalf("the same proof a second time: %v", err)
			}
		})
	}
	if len(reasons) < 10 { // with "" (valid); replay and the chain reasons in the other checks
		t.Errorf("the cases test only the reasons %v", reasons)
	}
}

// TestVerifyP256: a device with a P-256 key (the Android Keystore, a TPM) can prove.
func TestVerifyNonce(t *testing.T) {
	n := newNetwork(t)
	now := time.Now()
	dev, _, _ := sign.GenerateEd25519()
	c := proofCase{signer: dev, statements: []*signv1.Signed{n.statement(t, "n1", nil, dev.Public().Key, 2, now),
		n.statement(t, "n2", nil, dev.Public().Key, 2, now)}}
	v, err := deviceproof.New(deviceproof.Policy{Pin: n.pin, Chain: n.v2, Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	text, d := n.proof(t, c, now, nonce(1)), data("the key of wonko")
	for name, want := range map[string][]byte{"another nonce": nonce(2), "no nonce": nil, "a prefix": nonce(1)[:15]} {
		if _, err := v.VerifyNonce(text, d, want); deviceproof.ReasonOf(err) != deviceproof.ReasonWrongNonce {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The refused calls did not record the nonce.
	if r, err := v.VerifyNonce(text, d, nonce(1)); err != nil || r.DeviceID != deviceID {
		t.Errorf("the nonce of this system: %v %v", r, err)
	}
	if _, err := v.VerifyNonce(text, d, nonce(1)); deviceproof.ReasonOf(err) != deviceproof.ReasonReplay {
		t.Errorf("the same proof again: %v", err)
	}
}

func TestVerifyP256(t *testing.T) {
	n := newNetwork(t)
	now := time.Now()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dev := sign.NewP256Signer(k)
	key := dev.Public().Key
	text := n.proof(t, proofCase{signer: dev, statements: []*signv1.Signed{n.statement(t, "n1", nil, key, 2, now),
		n.statement(t, "n2", nil, key, 2, now)}}, now, nonce(0))
	v, err := deviceproof.New(deviceproof.Policy{Pin: n.pin, Chain: n.v2, Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := v.Verify(text, data("the key of wonko")); err != nil || res.KeyID != dev.Public().ID().String() {
		t.Fatalf("%+v %v", res, err)
	}
}

// TestChain (G-13): a false chain is refused; the verifier keeps the longest chain and refuses a shorter one, so the
// voters of an older manifest do not come back.
func TestChain(t *testing.T) {
	n := newNetwork(t)
	if _, err := deviceproof.New(deviceproof.Policy{Pin: strings.Repeat("00", 32), Chain: n.v2, Audience: audience}); deviceproof.ReasonOf(err) != deviceproof.ReasonBadChain {
		t.Fatalf("another pin: %v", err)
	}
	if _, err := deviceproof.New(deviceproof.Policy{Pin: n.pin, Chain: []byte("not a chain"), Audience: audience}); deviceproof.ReasonOf(err) != deviceproof.ReasonBadChain {
		t.Fatalf("a false chain: %v", err)
	}
	other := newNetwork(t) // the same network ID, other keys
	if _, err := deviceproof.New(deviceproof.Policy{Pin: n.pin, Chain: other.v2, Audience: audience}); deviceproof.ReasonOf(err) != deviceproof.ReasonBadChain {
		t.Fatalf("the chain of another network: %v", err)
	}
	if _, err := deviceproof.New(deviceproof.Policy{Pin: n.pin, Chain: n.v1, Audience: "Not A Label"}); err == nil {
		t.Fatal("an audience that is not a DNS label")
	}

	now := time.Now()
	dev, _, _ := sign.GenerateEd25519()
	key := dev.Public().Key
	oldVoters := []*signv1.Signed{n.statement(t, "n1", nil, key, 2, now), n.statement(t, "n3", nil, key, 2, now)}
	v, err := deviceproof.New(deviceproof.Policy{Pin: n.pin, Chain: n.v1, Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	// With version 1, n3 is a voter.
	if _, err := v.Verify(n.proof(t, proofCase{signer: dev, statements: oldVoters}, now, nonce(0)), data("the key of wonko")); err != nil {
		t.Fatalf("a proof with the voters of version 1: %v", err)
	}
	if err := v.SetChain(n.v2); err != nil || v.ChainVersion() != 2 {
		t.Fatalf("the longer chain: %v", err)
	}
	if err := v.SetChain(n.v1); deviceproof.ReasonOf(err) != deviceproof.ReasonShorterChain || v.ChainVersion() != 2 {
		t.Fatalf("the shorter chain after the longer one: %v (version %d)", err, v.ChainVersion())
	}
	if err := v.SetChain(other.v2); deviceproof.ReasonOf(err) != deviceproof.ReasonBadChain || v.ChainVersion() != 2 {
		t.Fatalf("a false chain: %v", err)
	}
	if _, err := v.Verify(n.proof(t, proofCase{signer: dev, statements: oldVoters}, now, nonce(1)), data("the key of wonko")); deviceproof.ReasonOf(err) != deviceproof.ReasonNoMajority {
		t.Fatalf("a proof with a voter of the old manifest after the longer chain: %v", err)
	}
}

// TestFormat: the text of a proof, its sizes and the checks of a request.
func TestFormat(t *testing.T) {
	for _, text := range []string{"", "MGD1:", "MGD1:!!", "MGD2:AAAA", "MGD1:" + strings.Repeat("A", deviceproof.MaxProof)} {
		if _, err := deviceproof.Decode(text); deviceproof.ReasonOf(err) != deviceproof.ReasonBadFormat {
			t.Errorf("%.20q: %v", text, err)
		}
	}
	for _, c := range []struct {
		aud         string
		data, nonce int
		ok          bool
	}{
		{"wonko", 32, 16, true}, {"wonko-2", 32, 64, true}, {"Wonko", 32, 16, false}, {"", 32, 16, false},
		{"wonko", 31, 16, false}, {"wonko", 32, 15, false}, {"wonko", 32, 65, false}, {"a.b", 32, 16, false},
	} {
		err := deviceproof.CheckRequest(c.aud, make([]byte, c.data), make([]byte, c.nonce))
		if (err == nil) != c.ok {
			t.Errorf("%q %d %d: %v", c.aud, c.data, c.nonce, err)
		}
	}
	// A memory store keeps a nonce until its end.
	clk := &clock{t: time.Now()}
	m := deviceproof.NewMemoryNonces(clk.now)
	if err := m.Use([]byte("n"), clk.t.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := m.Use([]byte("n"), clk.t.Add(time.Minute)); err != deviceproof.ErrUsed {
		t.Fatalf("a used nonce: %v", err)
	}
	clk.t = clk.t.Add(2 * time.Minute)
	if err := m.Use([]byte("n"), clk.t.Add(time.Minute)); err != nil {
		t.Fatalf("a nonce after its end: %v", err)
	}
}
