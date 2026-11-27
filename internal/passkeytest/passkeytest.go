// Package passkeytest is a software authenticator for the tests (ES256, attestation none, user verification): it
// makes passkeys and assertions as a browser with a security key does. Only tests use it.
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
)

// Key is a passkey of the software authenticator.
type Key struct {
	Priv *ecdsa.PrivateKey
	ID   []byte
	UV   bool // user verification (a PIN); false: only user presence
}

// New makes a passkey.
func New() (*Key, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	return &Key{Priv: k, ID: id, UV: true}, nil
}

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

// COSE is the public key in the COSE format of WebAuthn (EC2, ES256, P-256).
func (k *Key) COSE() []byte {
	raw, err := k.Priv.PublicKey.Bytes() // 0x04, X, Y
	if err != nil {
		panic(err)
	}
	x, y := raw[1:33], raw[33:65]
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01} // kty EC2, alg ES256, crv P-256
	out = append(append(out, 0x21), cborBytes(x)...)
	return append(append(out, 0x22), cborBytes(y)...)
}

// Flags are the flags of the authenticator data: user present, user verified (with UV), attested data.
func (k *Key) Flags(attested bool) byte {
	f := byte(0x01)
	if k.UV {
		f |= 0x04
	}
	if attested {
		f |= 0x40
	}
	return f
}

// ClientData is the clientDataJSON of a ceremony.
func ClientData(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin": origin, "crossOrigin": false})
	return b
}

// Assert signs an assertion for the challenge: the authenticator data (the RP ID hash, the flags, a counter of 0)
// and the signature over it and the hash of the client data.
func (k *Key) Assert(rpID string, challenge []byte, origin string) (authData, clientData, sig []byte, err error) {
	rp := sha256.Sum256([]byte(rpID))
	authData = append(rp[:], k.Flags(false), 0, 0, 0, 0)
	clientData = ClientData("webauthn.get", challenge, origin)
	ch := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), ch[:]...))
	sig, err = ecdsa.SignASN1(rand.Reader, k.Priv, digest[:])
	return authData, clientData, sig, err
}
