package k8stoken

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"
)

// The limits of a ServiceAccount token (plan 56 §5.2).
const (
	MaxToken    = 8 << 10 // bytes
	MaxLifetime = time.Hour
	// Skew is the tolerance of the clocks of the cluster and of the node for exp, nbf and iat.
	Skew = time.Minute
)

// Claims are the checked claims of a ServiceAccount token.
type Claims struct {
	Namespace         string
	ServiceAccount    string
	ServiceAccountUID string
	Pod               string // the name of the pod (in Namespace)
	PodUID            string
	Node              string // the Kubernetes node of the pod
	Expiry            time.Time
	IssuedAt          time.Time // iat: the state machine refuses a token that is not newer than the last one
	KeyID             string
	// Hash is the key of the replay check: SHA-256 of the signed part (header.claims). Another text of the same
	// token (an ECDSA signature with n-s, S-332) has the same hash.
	Hash [32]byte
}

// Expect is what the cluster object requires of a token.
type Expect struct {
	Issuer   string
	Audience string
	Keys     []Key
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type payload struct {
	Iss string          `json:"iss"`
	Aud json.RawMessage `json:"aud"`
	Exp *int64          `json:"exp"`
	Nbf *int64          `json:"nbf"`
	Iat *int64          `json:"iat"`
	K8s *struct {
		Namespace      string `json:"namespace"`
		ServiceAccount struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"serviceaccount"`
		Pod *struct {
			Name string `json:"name"`
			UID  string `json:"uid"`
		} `json:"pod"`
		Node *struct {
			Name string `json:"name"`
		} `json:"node"`
	} `json:"kubernetes.io"`
}

// ErrUnknownKey is the error of a token whose key ID is not pinned (the node makes a metric and an audit event).
var ErrUnknownKey = errors.New("the key ID of the token is not pinned in the cluster object")

// Verify checks a ServiceAccount token at now (plan 56 §5.2): the signature with a pinned key of its algorithm (RS256
// or ES256; each other algorithm is refused), iss, aud, exp (required), nbf, a lifetime of at most 1 hour (iat
// required), and the claim kubernetes.io with the ServiceAccount and the pod (a bound token).
func Verify(token string, want Expect, now time.Time) (*Claims, error) {
	if len(token) == 0 || len(token) > MaxToken {
		return nil, fmt.Errorf("the token has %d bytes (1 to %d)", len(token), MaxToken)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("the token is not a JWS in the compact form")
	}
	var h header
	if err := decodePart(parts[0], &h); err != nil {
		return nil, fmt.Errorf("the header: %w", err)
	}
	if h.Alg != algRS256 && h.Alg != algES256 {
		return nil, fmt.Errorf("the algorithm %q is not RS256 or ES256", h.Alg)
	}
	i := slices.IndexFunc(want.Keys, func(k Key) bool { return k.ID == h.Kid })
	if h.Kid == "" || i < 0 {
		return nil, ErrUnknownKey
	}
	key := want.Keys[i]
	if key.Alg != h.Alg {
		return nil, fmt.Errorf("the key %s is for %s, not %s", key.ID, key.Alg, h.Alg)
	}
	sig, err := strictB64.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("the signature is not base64url")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := verifySignature(key, digest[:], sig); err != nil {
		return nil, err
	}
	var p payload
	if err := decodePart(parts[1], &p); err != nil {
		return nil, fmt.Errorf("the claims: %w", err)
	}
	if p.Iss != want.Issuer {
		return nil, fmt.Errorf("the issuer %q is not the issuer of the cluster", p.Iss)
	}
	if !hasAudience(p.Aud, want.Audience) {
		return nil, fmt.Errorf("the token is not for the audience %s", want.Audience)
	}
	switch {
	case p.Exp == nil:
		return nil, errors.New("the token has no exp")
	case p.Iat == nil:
		return nil, errors.New("the token has no iat")
	}
	exp, iat := time.Unix(*p.Exp, 0), time.Unix(*p.Iat, 0)
	switch {
	case !now.Before(exp.Add(Skew)):
		return nil, errors.New("the token is expired")
	case iat.After(now.Add(Skew)):
		return nil, errors.New("the token is issued in the future")
	case p.Nbf != nil && time.Unix(*p.Nbf, 0).After(now.Add(Skew)):
		return nil, errors.New("the token is not valid yet (nbf)")
	case exp.Sub(iat) > MaxLifetime:
		return nil, fmt.Errorf("the lifetime of the token is %s, more than %s", exp.Sub(iat), MaxLifetime)
	case p.K8s == nil || p.K8s.Namespace == "" || p.K8s.ServiceAccount.Name == "" || p.K8s.ServiceAccount.UID == "":
		return nil, errors.New("the token has no claim kubernetes.io with the namespace and the ServiceAccount")
	case p.K8s.Pod == nil || p.K8s.Pod.Name == "" || p.K8s.Pod.UID == "":
		return nil, errors.New("the token is not bound to a pod")
	}
	c := &Claims{Namespace: p.K8s.Namespace, ServiceAccount: p.K8s.ServiceAccount.Name,
		ServiceAccountUID: p.K8s.ServiceAccount.UID, Pod: p.K8s.Pod.Name, PodUID: p.K8s.Pod.UID, Expiry: exp,
		IssuedAt: iat, KeyID: key.ID, Hash: sha256.Sum256([]byte(parts[0] + "." + parts[1]))}
	if p.K8s.Node != nil {
		c.Node = p.K8s.Node.Name
	}
	return c, nil
}

// strictB64 is the strict base64url of a JWS (S-332): the unused bits of the last character must be zero, so a text
// has one form.
var strictB64 = base64.RawURLEncoding.Strict()

func decodePart(s string, v any) error {
	b, err := strictB64.DecodeString(s)
	if err != nil {
		return errors.New("not base64url")
	}
	return json.Unmarshal(b, v)
}

func verifySignature(k Key, digest, sig []byte) error {
	switch pub := k.Pub.(type) {
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig); err != nil {
			return errors.New("the signature is not valid")
		}
	case *ecdsa.PublicKey:
		if len(sig) != 64 {
			return errors.New("the ES256 signature is not 64 bytes")
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return errors.New("the signature is not valid")
		}
	default:
		return errors.New("the key type is not known")
	}
	return nil
}

// hasAudience reports whether aud (a string or an array of strings) has the audience.
func hasAudience(aud json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(aud, &one) == nil {
		return one == want
	}
	var list []string
	return json.Unmarshal(aud, &list) == nil && slices.Contains(list, want)
}

// Replay remembers the hashes of the used tokens until their expiry (plan 56 §5.2: a token is good for one call).
// It is safe for concurrent use.
type Replay struct {
	mu   sync.Mutex
	used map[[32]byte]use
}

type use struct {
	expiry time.Time
	bind   [32]byte // the hash of the binding of UseFor (zero: none)
	bound  bool
}

// MaxReplay limits the remembered tokens; a full cache refuses new tokens until the old ones expire.
const MaxReplay = 100_000

// Use records the token of c at now and reports whether it was new; false for a token that was used before (or a
// full cache).
func (r *Replay) Use(c *Claims, now time.Time) bool { return r.use(c, nil, now) }

// UseFor is Use for one binding (for example the key of a proxy, S-331): the same token with the same binding again is
// permitted (the statement of the signer and then the certificate of the key); another binding is refused.
func (r *Replay) UseFor(c *Claims, bind []byte, now time.Time) bool {
	if len(bind) == 0 {
		return false
	}
	return r.use(c, bind, now)
}

func (r *Replay) use(c *Claims, bind []byte, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.used == nil {
		r.used = map[[32]byte]use{}
	}
	u := use{expiry: c.Expiry, bound: bind != nil}
	if bind != nil {
		u.bind = sha256.Sum256(bind)
	}
	if old, ok := r.used[c.Hash]; ok {
		return old.bound && u.bound && old.bind == u.bind
	}
	if len(r.used) >= MaxReplay {
		for h, old := range r.used {
			if !now.Before(old.expiry.Add(Skew)) {
				delete(r.used, h)
			}
		}
		if len(r.used) >= MaxReplay {
			return false
		}
	}
	r.used[c.Hash] = u
	return true
}
