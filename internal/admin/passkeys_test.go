package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"google.golang.org/protobuf/proto"
)

// softKey is a software authenticator for the tests (ES256, attestation none): it answers the options of the node
// as a browser with a security key does.
type softKey struct {
	key *ecdsa.PrivateKey
	id  []byte
	uv  bool // user verification (a PIN); false: only user presence
}

var b64 = base64.RawURLEncoding

func newSoftKey(t *testing.T) *softKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &softKey{key: k, id: id, uv: true}
}

// cborHead encodes the head of a CBOR item (major type, argument).
func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }

func (k *softKey) cose() []byte {
	raw, err := k.key.PublicKey.Bytes() // 0x04, X, Y
	if err != nil {
		panic(err)
	}
	x, y := raw[1:33], raw[33:65]
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01} // kty EC2, alg ES256, crv P-256
	out = append(append(out, 0x21), cborBytes(x)...)
	return append(append(out, 0x22), cborBytes(y)...)
}

func (k *softKey) flags(attested bool) byte {
	f := byte(0x01) // user present
	if k.uv {
		f |= 0x04
	}
	if attested {
		f |= 0x40
	}
	return f
}

type creationOptions struct {
	Challenge string `json:"challenge"`
	RP        struct {
		ID string `json:"id"`
	} `json:"rp"`
	RPID string `json:"rpId"`
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// create answers navigator.credentials.create.
func (k *softKey) create(t *testing.T, options []byte, origin string) []byte {
	t.Helper()
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(o.RP.ID))
	auth := append(rp[:], k.flags(true), 0, 0, 0, 0)
	auth = append(auth, make([]byte, 16)...) // AAGUID
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(k.id)))
	auth = append(append(auth, k.id...), k.cose()...)
	att := []byte{0xa3}
	att = append(append(att, cborText("fmt")...), cborText("none")...)
	att = append(append(att, cborText("attStmt")...), 0xa0)
	att = append(append(att, cborText("authData")...), cborBytes(auth)...)
	r, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(clientData("webauthn.create", o.Challenge, origin)),
			"attestationObject": b64.EncodeToString(att), "transports": []string{"usb"}}})
	return r
}

// get answers navigator.credentials.get.
func (k *softKey) get(t *testing.T, options []byte, origin string) []byte {
	t.Helper()
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(o.RPID))
	auth := append(rp[:], k.flags(false), 0, 0, 0, 0)
	cd := clientData("webauthn.get", o.Challenge, origin)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	r, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(k.id), "rawId": b64.EncodeToString(k.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(auth),
			"signature": b64.EncodeToString(sig)}})
	return r
}

const guiOrigin = "http://localhost:4567"

func (k *softKey) register(t *testing.T, c *Client, name string) error {
	t.Helper()
	ctx := context.Background()
	opt, ch, err := c.BeginWebAuthn(ctx, WebAuthnRegister, "", guiOrigin)
	if err != nil {
		return err
	}
	return c.RegisterPasskey(ctx, name, ch, k.create(t, opt, guiOrigin))
}

func (k *softKey) login(t *testing.T, c *Client, origin string) (*signv1.Signed, []byte, error) {
	t.Helper()
	opt, ch, err := c.BeginWebAuthn(context.Background(), WebAuthnLogin, "alice", guiOrigin)
	if err != nil {
		return nil, nil, err
	}
	resp := k.get(t, opt, origin)
	return ch, resp, c.LoginWebAuthn(context.Background(), ch, resp)
}

func TestPasskeys(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	setupLogin(t, c, "alice")
	key := newSoftKey(t)

	if _, _, err := c.BeginWebAuthn(ctx, WebAuthnRegister, "", "http://evil.example:4567"); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("an origin other than localhost: %v", err)
	}
	if _, _, err := c.BeginWebAuthn(ctx, WebAuthnLogin, "alice", guiOrigin); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a login without a passkey: %v", err)
	}
	noPIN := newSoftKey(t)
	noPIN.uv = false
	if err := noPIN.register(t, c, "no PIN"); connect.CodeOf(err) != connect.CodeInvalidArgument ||
		!strings.Contains(strings.ToLower(err.Error()), "verif") {
		t.Fatalf("a registration without user verification: %v", err)
	} else {
		t.Logf("refused as expected: %v", err)
	}
	who, err := c.WhoAmI(ctx)
	if err != nil || fmt.Sprint(who.GetAuthMethods()) != "[password recovery totp webauthn]" || who.GetStepUpCritical() != "any" ||
		who.GetRecommendPasskeyStepUp() {
		t.Fatalf("the auth settings of a new network: %v %q %v (%v)", who.GetAuthMethods(), who.GetStepUpCritical(),
			who.GetRecommendPasskeyStepUp(), err)
	}
	if err := key.register(t, c, "key 1"); err != nil {
		t.Fatalf("register: %v", err)
	}
	if who, _ := c.WhoAmI(ctx); !who.GetRecommendPasskeyStepUp() {
		t.Fatal("the owner has a passkey: the recommendation of question 133")
	}
	creds, err := c.OwnCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	var keyID string
	for _, cr := range creds {
		names = append(names, cr.GetType()+":"+cr.GetName())
		if cr.GetType() == "webauthn" {
			keyID = cr.GetId()
		}
	}
	if fmt.Sprint(names) != "[password: totp: webauthn:key 1]" {
		t.Fatalf("own credentials: %v", names)
	}

	// The login with the passkey alone (question 138).
	c.Session = nil
	ch, resp, err := key.login(t, c, guiOrigin)
	if err != nil {
		t.Fatalf("passkey login: %v", err)
	}
	who, err = c.WhoAmI(ctx)
	if err != nil || fmt.Sprint(who.GetSession().GetAuth()) != "[webauthn]" || who.GetLogin() != "alice" {
		t.Fatalf("session after the passkey login: %v %v", who.GetSession(), err)
	}
	if err := c.LoginWebAuthn(ctx, ch, resp); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a second use of the challenge: %v", err)
	}
	if _, _, err := key.login(t, c, "http://localhost:9999"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a response for another origin: %v", err)
	}
	key.uv = false
	if _, _, err := key.login(t, c, guiOrigin); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a passkey without user verification: %v", err)
	}
	key.uv = true
	if _, _, err := newSoftKey(t).login(t, c, guiOrigin); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("an unknown key: %v", err)
	}

	// A challenge of the kind login is not a step-up, and a token for another device is refused.
	opt, ch, err := c.BeginWebAuthn(ctx, WebAuthnLogin, "alice", guiOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.StepUpWebAuthn(ctx, ch, key.get(t, opt, guiOrigin)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a login challenge as a step-up: %v", err)
	}
	opt, ch, err = c.BeginWebAuthn(ctx, WebAuthnStepUp, "", guiOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.StepUpWebAuthn(ctx, ch, key.get(t, opt, guiOrigin)); err != nil {
		t.Fatalf("step-up with the passkey: %v", err)
	}
	if who, _ := c.WhoAmI(ctx); fmt.Sprint(who.GetSession().GetStepUpAuth()) != "[webauthn]" {
		t.Fatalf("the factors of the step-up: %v", who.GetSession().GetStepUpAuth())
	}
	tampered := proto.Clone(ch).(*signv1.Signed)
	tampered.Body = append([]byte{}, tampered.Body...)
	tampered.Body[len(tampered.Body)-1] ^= 1
	if err := c.LoginWebAuthn(ctx, tampered, key.get(t, opt, guiOrigin)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a changed challenge token: %v", err)
	}

	// At most 10 passkeys; the removal; then no passkey login.
	for i := 2; i <= 10; i++ {
		if err := newSoftKey(t).register(t, c, fmt.Sprintf("key %d", i)); err != nil {
			t.Fatalf("register key %d: %v", i, err)
		}
	}
	if err := newSoftKey(t).register(t, c, "key 11"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("an 11th passkey: %v", err)
	}
	if err := c.RemovePasskey(ctx, keyID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := c.RemovePasskey(ctx, keyID); err == nil {
		t.Fatal("a second removal of the same passkey")
	}
	if _, _, err := key.login(t, c, guiOrigin); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("a login with a removed passkey: %v", err)
	}
	creds, _ = c.OwnCredentials(ctx)
	types := map[string]int{}
	for _, cr := range creds {
		types[cr.GetType()]++
	}
	if types["password"] != 1 || types["totp"] != 1 || types["webauthn"] != 9 {
		t.Fatalf("after the removal: %v", types)
	}
}
