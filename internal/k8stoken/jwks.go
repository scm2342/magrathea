// Package k8stoken checks the ServiceAccount tokens of a Kubernetes cluster (plan 56 §5, ADR-0085): the pinned keys
// of the cluster object, and the tokens that the operator and the proxies send.
package k8stoken

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"unicode"
)

// The limits of a pinned key set.
const (
	MaxJWKS     = 64 << 10 // bytes
	MaxKeys     = 16
	maxKeyID    = 256
	minRSABits  = 2048
	maxRSABits  = 8192
	algRS256    = "RS256"
	algES256    = "ES256"
	ktyRSA      = "RSA"
	ktyEC       = "EC"
	curveP256   = "P-256"
	useSign     = "sig"
	maxExponent = 1<<31 - 1
)

// Key is a pinned public key of a cluster: *rsa.PublicKey (RS256) or *ecdsa.PublicKey (ES256 on P-256).
type Key struct {
	ID  string
	Alg string
	Pub crypto.PublicKey
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// ParseJWKS reads a JSON Web Key Set (the output of kubectl get --raw /openid/v1/jwks). It accepts only RS256 keys
// (RSA from 2048 bits) and ES256 keys (P-256), each with a key ID; it refuses each other key type and algorithm (also
// none and HMAC), a private key, and a duplicate key ID. The result has the order of the set.
func ParseJWKS(b []byte) ([]Key, error) {
	if len(b) == 0 || len(b) > MaxJWKS {
		return nil, fmt.Errorf("the key set has %d bytes (1 to %d)", len(b), MaxJWKS)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, fmt.Errorf("the key set is not JSON: %w", err)
	}
	if len(set.Keys) == 0 || len(set.Keys) > MaxKeys {
		return nil, fmt.Errorf("the key set has %d keys (1 to %d)", len(set.Keys), MaxKeys)
	}
	var out []Key
	for i, raw := range set.Keys {
		var all map[string]json.RawMessage
		if err := json.Unmarshal(raw, &all); err != nil {
			return nil, fmt.Errorf("key %d: %w", i, err)
		}
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			if _, ok := all[private]; ok {
				return nil, fmt.Errorf("key %d: has the private part %q", i, private)
			}
		}
		var k jwk
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, fmt.Errorf("key %d: %w", i, err)
		}
		if k.Kid == "" || len(k.Kid) > maxKeyID || strings.ContainsFunc(k.Kid, unicode.IsControl) {
			return nil, fmt.Errorf("key %d: the key ID is empty, too long or has control characters", i)
		}
		if slices.ContainsFunc(out, func(o Key) bool { return o.ID == k.Kid }) {
			return nil, fmt.Errorf("key %d: the key ID %q is twice in the set", i, k.Kid)
		}
		if k.Use != "" && k.Use != useSign {
			return nil, fmt.Errorf("key %s: the use %q is not %q", k.Kid, k.Use, useSign)
		}
		key, err := parseKey(k)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", k.Kid, err)
		}
		out = append(out, key)
	}
	return out, nil
}

func parseKey(k jwk) (Key, error) {
	switch k.Kty {
	case ktyRSA:
		if k.Alg != "" && k.Alg != algRS256 {
			return Key{}, fmt.Errorf("the algorithm %q is not %s", k.Alg, algRS256)
		}
		n, err := b64int(k.N)
		if err != nil {
			return Key{}, fmt.Errorf("n: %w", err)
		}
		e, err := b64int(k.E)
		if err != nil {
			return Key{}, fmt.Errorf("e: %w", err)
		}
		if bits := n.BitLen(); bits < minRSABits || bits > maxRSABits {
			return Key{}, fmt.Errorf("the RSA key has %d bits (%d to %d)", bits, minRSABits, maxRSABits)
		}
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > maxExponent || e.Bit(0) == 0 {
			return Key{}, errors.New("the RSA exponent is not an odd number from 3 to 2^31-1")
		}
		return Key{ID: k.Kid, Alg: algRS256, Pub: &rsa.PublicKey{N: n, E: int(e.Int64())}}, nil
	case ktyEC:
		if k.Alg != "" && k.Alg != algES256 {
			return Key{}, fmt.Errorf("the algorithm %q is not %s", k.Alg, algES256)
		}
		if k.Crv != curveP256 {
			return Key{}, fmt.Errorf("the curve %q is not %s", k.Crv, curveP256)
		}
		x, errX := b64fixed(k.X, 32)
		y, errY := b64fixed(k.Y, 32)
		if errX != nil || errY != nil {
			return Key{}, errors.New("x or y is not 32 bytes in base64url")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return Key{}, fmt.Errorf("the point is not on P-256: %w", err)
		}
		return Key{ID: k.Kid, Alg: algES256, Pub: pub}, nil
	default:
		return Key{}, fmt.Errorf("the key type %q is not RSA or EC", k.Kty)
	}
}

func b64int(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("not base64url")
	}
	return new(big.Int).SetBytes(b), nil
}

func b64fixed(s string, n int) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != n {
		return nil, errors.New("not base64url of the size")
	}
	return b, nil
}

// KeyIDs returns the key IDs of a key set that ParseJWKS accepts, sorted; nil for another set.
func KeyIDs(b []byte) []string {
	keys, err := ParseJWKS(b)
	if err != nil {
		return nil
	}
	var out []string
	for _, k := range keys {
		out = append(out, k.ID)
	}
	slices.Sort(out)
	return out
}
