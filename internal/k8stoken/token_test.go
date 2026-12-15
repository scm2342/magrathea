package k8stoken

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// issuer is a test cluster: an ES256 and an RS256 key.
type issuer struct {
	ec  *ecdsa.PrivateKey
	rsa *rsa.PrivateKey
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &issuer{ec: ec, rsa: rk}
}

func (i *issuer) expect(t *testing.T) Expect {
	t.Helper()
	raw, _ := i.ec.PublicKey.Bytes()
	jwks, _ := json.Marshal(map[string]any{"keys": []any{
		map[string]any{"kty": "EC", "kid": "ec", "crv": "P-256", "x": b64(raw[1:33]), "y": b64(raw[33:])},
		map[string]any{"kty": "RSA", "kid": "rsa", "n": b64(i.rsa.N.Bytes()), "e": b64(big.NewInt(int64(i.rsa.E)).Bytes())},
	}})
	keys, err := ParseJWKS(jwks)
	if err != nil {
		t.Fatal(err)
	}
	return Expect{Issuer: "https://kubernetes.default.svc", Audience: "magrathea:net_1", Keys: keys}
}

// claims are the claims of a bound token of the pod proxy-0 at now.
func claims(now time.Time) map[string]any {
	return map[string]any{"iss": "https://kubernetes.default.svc", "aud": []string{"magrathea:net_1"},
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"kubernetes.io": map[string]any{"namespace": "magrathea-system",
			"serviceaccount": map[string]any{"name": "proxy-gitlab", "uid": "sa-1"},
			"pod":            map[string]any{"name": "proxy-0", "uid": "pod-1"}, "node": map[string]any{"name": "k1"}}}
}

func (i *issuer) sign(t *testing.T, alg, kid string, c map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	p, _ := json.Marshal(c)
	in := b64(h) + "." + b64(p)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	switch alg {
	case "ES256":
		r, s, err := ecdsa.Sign(rand.Reader, i.ec, d[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "RS256":
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, i.rsa, crypto.SHA256, d[:]); err != nil {
			t.Fatal(err)
		}
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerify(t *testing.T) {
	is := newIssuer(t)
	want := is.expect(t)
	now := time.Unix(1_800_000_000, 0)
	for _, alg := range []struct{ alg, kid string }{{"ES256", "ec"}, {"RS256", "rsa"}} {
		c, err := Verify(is.sign(t, alg.alg, alg.kid, claims(now)), want, now)
		if err != nil || c.Namespace != "magrathea-system" || c.ServiceAccount != "proxy-gitlab" || c.ServiceAccountUID != "sa-1" ||
			c.Pod != "proxy-0" || c.PodUID != "pod-1" || c.Node != "k1" || c.KeyID != alg.kid {
			t.Fatalf("%s: %+v, %v", alg.alg, c, err)
		}
	}
	edit := func(f func(map[string]any)) map[string]any {
		c := claims(now)
		f(c)
		return c
	}
	for name, x := range map[string]struct {
		token string
		want  string
	}{
		"none":          {is.sign(t, "none", "ec", claims(now)), "algorithm"},
		"hs256":         {is.sign(t, "HS256", "ec", claims(now)), "algorithm"},
		"wrong alg":     {is.sign(t, "RS256", "ec", claims(now)), "is for ES256"},
		"unknown kid":   {is.sign(t, "ES256", "other", claims(now)), "not pinned"},
		"issuer":        {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { c["iss"] = "https://evil" })), "issuer"},
		"audience":      {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { c["aud"] = "kubernetes" })), "audience"},
		"no exp":        {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { delete(c, "exp") })), "no exp"},
		"no iat":        {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { delete(c, "iat") })), "no iat"},
		"expired":       {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() })), "expired"},
		"nbf":           {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { c["nbf"] = now.Add(5 * time.Minute).Unix() })), "nbf"},
		"long":          {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { c["exp"] = now.Add(2 * time.Hour).Unix() })), "lifetime"},
		"not k8s":       {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { delete(c, "kubernetes.io") })), "kubernetes.io"},
		"not bound":     {is.sign(t, "ES256", "ec", edit(func(c map[string]any) { delete(c["kubernetes.io"].(map[string]any), "pod") })), "pod"},
		"bad signature": {is.sign(t, "ES256", "ec", claims(now))[:40] + "x" + is.sign(t, "ES256", "ec", claims(now))[41:], ""},
		"not a jws":     {"a.b", "compact"},
	} {
		_, err := Verify(x.token, want, now)
		if err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
	if _, err := Verify(is.sign(t, "ES256", "other", claims(now)), want, now); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown key: %v", err)
	}
	// A token with a forged signature over changed claims.
	good := is.sign(t, "ES256", "ec", claims(now))
	parts := strings.Split(good, ".")
	forged, _ := json.Marshal(edit(func(c map[string]any) { c["kubernetes.io"].(map[string]any)["namespace"] = "other" }))
	if _, err := Verify(parts[0]+"."+b64(forged)+"."+parts[2], want, now); err == nil {
		t.Error("changed claims accepted")
	}
}

func TestReplay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var r Replay
	c := &Claims{Hash: [32]byte{1}, Expiry: now.Add(time.Minute)}
	if !r.Use(c, now) || r.Use(c, now) {
		t.Error("a token is good for one call")
	}
}

// FuzzVerify: an untrusted token never panics and is never accepted without a valid signature.
func FuzzVerify(f *testing.F) {
	f.Add("eyJhbGciOiJFUzI1NiIsImtpZCI6ImVjIn0.e30.AAAA")
	f.Add("a.b.c")
	f.Fuzz(func(t *testing.T, token string) {
		keys, err := ParseJWKS([]byte(`{"keys":[{"kty":"EC","kid":"ec","crv":"P-256",` +
			`"x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(token, Expect{Issuer: "i", Audience: "magrathea:a", Keys: keys}, time.Unix(1_800_000_000, 0)); err == nil {
			t.Fatalf("accepted %q", token)
		}
	})
}

// TestS332OneTokenOneHash (SR-2026-12-15): another text of the same signed token (the unused bits of the last
// base64url character, an ECDSA signature with n-s) is refused or has the same replay hash; the hash is of the signed
// part, and the claims have iat.
func TestS332OneTokenOneHash(t *testing.T) {
	is := newIssuer(t)
	want := is.expect(t)
	now := time.Unix(1_800_000_000, 0)
	for _, alg := range []struct{ alg, kid string }{{"ES256", "ec"}, {"RS256", "rsa"}} {
		tok := is.sign(t, alg.alg, alg.kid, claims(now))
		c, err := Verify(tok, want, now)
		if err != nil {
			t.Fatal(err)
		}
		if !c.IssuedAt.Equal(now) {
			t.Errorf("%s: iat %v", alg.alg, c.IssuedAt)
		}
		// The last character with other unused bits: the same signature bytes, another text.
		last := tok[len(tok)-1]
		const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		i := strings.IndexByte(abc, last)
		for _, j := range []int{i ^ 1, i ^ 2, i ^ 3} {
			other := tok[:len(tok)-1] + string(abc[j])
			if c2, err := Verify(other, want, now); err == nil && c2.Hash != c.Hash {
				t.Errorf("%s: another text %q has another hash", alg.alg, other[len(other)-4:])
			}
		}
	}
	// ECDSA: (r, n-s) is a valid signature of the same text.
	tok := is.sign(t, "ES256", "ec", claims(now))
	parts := strings.Split(tok, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	s := new(big.Int).SetBytes(sig[32:])
	s.Sub(elliptic.P256().Params().N, s)
	other := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(append(sig[:32:32], s.FillBytes(make([]byte, 32))...))
	c, _ := Verify(tok, want, now)
	if c2, err := Verify(other, want, now); err == nil && c2.Hash != c.Hash {
		t.Error("ES256: the signature with n-s has another hash")
	}
}
