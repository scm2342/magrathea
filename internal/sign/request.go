package sign

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// RequestHeaderName is the HTTP header of a signed request (plans/16).
const RequestHeaderName = "Magrathea-Signature"

// RequestHeader is the content of the Magrathea-Signature header.
type RequestHeader struct {
	KeyID     KeyID
	Algorithm signv1.Algorithm
	TS        int64 // Unix milliseconds
	Nonce     [16]byte
	Node      string
	Sig       []byte
}

const maxHeaderLen = 512

// String encodes h: v=1;k=<key id>;a=<algorithm>;t=<ms>;n=<nonce>;d=<node>;s=<signature> (base64url).
func (h RequestHeader) String() string {
	b64 := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf("v=1;k=%s;a=%d;t=%d;n=%s;d=%s;s=%s",
		b64(h.KeyID[:]), int32(h.Algorithm), h.TS, b64(h.Nonce[:]), h.Node, b64(h.Sig))
}

// Errors of request verification.
var (
	ErrBadHeader  = errors.New("sign: malformed request signature header")
	ErrClock      = errors.New("sign: request time outside the permitted clock difference")
	ErrWrongNode  = errors.New("sign: request for a different node")
	ErrReplay     = errors.New("sign: request replayed")
	ErrUnknownKey = errors.New("sign: unknown key")
	ErrRateLimit  = errors.New("sign: too many requests for this key")
)

// ParseRequestHeader parses the Magrathea-Signature header strictly. Each field must occur exactly once.
func ParseRequestHeader(s string) (RequestHeader, error) {
	var h RequestHeader
	if len(s) == 0 || len(s) > maxHeaderLen {
		return h, ErrBadHeader
	}
	fields := map[string]string{}
	for _, part := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || k == "" {
			return h, ErrBadHeader
		}
		if _, dup := fields[k]; dup {
			return h, ErrBadHeader
		}
		fields[k] = v
	}
	if len(fields) != 7 || fields["v"] != "1" {
		return h, ErrBadHeader
	}
	dec := base64.RawURLEncoding.DecodeString
	kid, err := dec(fields["k"])
	if err != nil || len(kid) != len(h.KeyID) {
		return h, ErrBadHeader
	}
	copy(h.KeyID[:], kid)
	alg, err := strconv.ParseInt(fields["a"], 10, 32)
	if err != nil {
		return h, ErrBadHeader
	}
	h.Algorithm = signv1.Algorithm(alg)
	if h.TS, err = strconv.ParseInt(fields["t"], 10, 64); err != nil {
		return h, ErrBadHeader
	}
	nonce, err := dec(fields["n"])
	if err != nil || len(nonce) != len(h.Nonce) {
		return h, ErrBadHeader
	}
	copy(h.Nonce[:], nonce)
	h.Node = fields["d"]
	if !validField(h.Node) {
		return h, ErrBadHeader
	}
	if h.Sig, err = dec(fields["s"]); err != nil || len(h.Sig) == 0 || len(h.Sig) > 128 {
		return h, ErrBadHeader
	}
	return h, nil
}

// validField reports whether s can be a line of the signed request text (no line break, not empty, short).
func validField(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsAny(s, "\n\r;")
}

// RequestMessage returns the text that a request signature covers (plans/16):
// method \n path \n node \n ts \n hex(nonce) \n hex(sha256(body)).
func RequestMessage(method, path, node string, ts int64, nonce [16]byte, body []byte) ([]byte, error) {
	if !validField(method) || !validField(path) || !validField(node) {
		return nil, ErrBadHeader
	}
	sum := sha256.Sum256(body)
	text := strings.Join([]string{method, path, node, strconv.FormatInt(ts, 10), hex.EncodeToString(nonce[:]),
		hex.EncodeToString(sum[:])}, "\n")
	return Message(PurposeRequest, []byte(text)), nil
}

// SignRequest returns the Magrathea-Signature header value for a request to node.
func SignRequest(s Signer, method, path, node string, body []byte, now time.Time, rnd io.Reader) (string, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	h := RequestHeader{Node: node, TS: now.UnixMilli()}
	if _, err := io.ReadFull(rnd, h.Nonce[:]); err != nil {
		return "", err
	}
	msg, err := RequestMessage(method, path, node, h.TS, h.Nonce, body)
	if err != nil {
		return "", err
	}
	if h.Sig, err = s.Sign(msg); err != nil {
		return "", err
	}
	pub := s.Public()
	h.KeyID, h.Algorithm = pub.ID(), pub.Algorithm
	return h.String(), nil
}

// RequestVerifier verifies signed requests for one node, with replay protection.
type RequestVerifier struct {
	node        string
	skew        time.Duration
	window      time.Duration
	maxPerKey   int
	now         func() time.Time
	mu          sync.Mutex
	nonces      map[KeyID]map[[16]byte]int64 // expiry in Unix ms
	lastCleanup int64
}

// RequestVerifierConfig configures a RequestVerifier. Zero values mean the defaults of plans/16.
type RequestVerifierConfig struct {
	Node      string
	Skew      time.Duration    // permitted clock difference, default 5 min
	Window    time.Duration    // nonce memory, default 10 min; must be at least 2 × Skew
	MaxPerKey int              // nonces of one key in the window, default 10000
	Now       func() time.Time // default time.Now
}

// NewRequestVerifier returns a verifier for requests to cfg.Node.
func NewRequestVerifier(cfg RequestVerifierConfig) (*RequestVerifier, error) {
	if !validField(cfg.Node) {
		return nil, fmt.Errorf("sign: invalid node name %q", cfg.Node)
	}
	if cfg.Skew == 0 {
		cfg.Skew = 5 * time.Minute
	}
	if cfg.Window == 0 {
		cfg.Window = 2 * cfg.Skew
	}
	// A nonce must be remembered as long as its time stamp is accepted: else a replay is possible.
	if cfg.Window < 2*cfg.Skew {
		return nil, fmt.Errorf("sign: nonce window %v must be at least 2 × skew %v", cfg.Window, cfg.Skew)
	}
	if cfg.MaxPerKey == 0 {
		cfg.MaxPerKey = 10000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &RequestVerifier{node: cfg.Node, skew: cfg.Skew, window: cfg.Window, maxPerKey: cfg.MaxPerKey,
		now: cfg.Now, nonces: map[KeyID]map[[16]byte]int64{}}, nil
}

// Verify checks the header of a request and returns the key ID of the signer. lookup finds the public key of a
// key ID (for example, the signing key of an active device). The nonce is stored only after a valid signature.
func (v *RequestVerifier) Verify(header, method, path string, body []byte, lookup func(KeyID) (PublicKey, bool)) (KeyID, error) {
	h, err := ParseRequestHeader(header)
	if err != nil {
		return KeyID{}, err
	}
	if h.Node != v.node {
		return KeyID{}, ErrWrongNode
	}
	now := v.now().UnixMilli()
	if d := now - h.TS; d > v.skew.Milliseconds() || -d > v.skew.Milliseconds() {
		return KeyID{}, ErrClock
	}
	k, ok := lookup(h.KeyID)
	if !ok || k.ID() != h.KeyID {
		return KeyID{}, ErrUnknownKey
	}
	msg, err := RequestMessage(method, path, h.Node, h.TS, h.Nonce, body)
	if err != nil {
		return KeyID{}, err
	}
	if h.Algorithm != k.Algorithm || !k.verify(msg, h.Sig) {
		return KeyID{}, ErrBadSignature
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	v.cleanup(now)
	seen := v.nonces[h.KeyID]
	if seen == nil {
		seen = map[[16]byte]int64{}
		v.nonces[h.KeyID] = seen
	}
	if exp, dup := seen[h.Nonce]; dup && exp > now {
		return KeyID{}, ErrReplay
	}
	if len(seen) >= v.maxPerKey {
		return KeyID{}, ErrRateLimit
	}
	seen[h.Nonce] = now + v.window.Milliseconds()
	return h.KeyID, nil
}

// cleanup removes expired nonces, at most once a second. The caller holds v.mu.
func (v *RequestVerifier) cleanup(now int64) {
	if now-v.lastCleanup < 1000 {
		return
	}
	v.lastCleanup = now
	for id, seen := range v.nonces {
		for n, exp := range seen {
			if exp <= now {
				delete(seen, n)
			}
		}
		if len(seen) == 0 {
			delete(v.nonces, id)
		}
	}
}
