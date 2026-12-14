package k8stoken

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// rsaJWK is the JWK of a new RSA key with the bits.
func rsaJWK(t *testing.T, kid string, bits int) map[string]any {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig", "n": b64(k.N.Bytes()),
		"e": b64(big.NewInt(int64(k.E)).Bytes())}
}

func ecJWK(t *testing.T, kid string) map[string]any {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"kty": "EC", "kid": kid, "crv": "P-256", "x": b64(raw[1:33]), "y": b64(raw[33:])}
}

func set(t *testing.T, keys ...map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseJWKS(t *testing.T) {
	good := rsaJWK(t, "a", 2048)
	ec := ecJWK(t, "b")
	keys, err := ParseJWKS(set(t, good, ec))
	if err != nil || len(keys) != 2 || keys[0].Alg != "RS256" || keys[1].Alg != "ES256" {
		t.Fatalf("keys %v, %v", keys, err)
	}
	if ids := KeyIDs(set(t, ec, good)); strings.Join(ids, ",") != "a,b" {
		t.Errorf("key IDs %v", ids)
	}
	with := func(base map[string]any, k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range base {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for name, c := range map[string]struct {
		b    []byte
		want string
	}{
		"empty":         {[]byte(`{"keys":[]}`), "keys"},
		"not json":      {[]byte(`keys`), "not JSON"},
		"none":          {set(t, with(good, "alg", "none")), "algorithm"},
		"hmac type":     {set(t, map[string]any{"kty": "oct", "kid": "h", "k": "c2VjcmV0"}), "private part"},
		"hmac alg":      {set(t, with(good, "alg", "HS256")), "algorithm"},
		"ps256":         {set(t, with(good, "alg", "PS256")), "algorithm"},
		"small rsa":     {set(t, rsaJWK(t, "s", 1024)), "bits"},
		"even exponent": {set(t, with(good, "e", b64([]byte{2}))), "exponent"},
		"no kid":        {set(t, with(good, "kid", nil)), "key ID"},
		"twice":         {set(t, good, good), "twice"},
		"private rsa":   {set(t, with(good, "d", "AQAB")), "private part"},
		"encryption":    {set(t, with(good, "use", "enc")), "use"},
		"p384":          {set(t, with(ec, "crv", "P-384")), "curve"},
		"es384":         {set(t, with(ec, "alg", "ES384")), "algorithm"},
		"off curve":     {set(t, with(ec, "y", b64(make([]byte, 32)))), "P-256"},
		"control kid":   {set(t, with(good, "kid", "a\x1b[2J")), "control"},
		"too large":     {append(set(t, good), make([]byte, MaxJWKS)...), "bytes"},
	} {
		if _, err := ParseJWKS(c.b); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	var many []map[string]any
	for i := range MaxKeys + 1 {
		many = append(many, ecJWK(t, string(rune('a'+i))))
	}
	if _, err := ParseJWKS(set(t, many...)); err == nil {
		t.Error("17 keys accepted")
	}
}
