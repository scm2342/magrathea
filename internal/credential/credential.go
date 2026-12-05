// Package credential implements the local credentials of users (plans/07, plans/13): argon2id password hashes,
// TOTP (RFC 6238), recovery codes, and the encryption of the records to the credential key (NaCl sealed box,
// X25519). Only credential nodes have the private credential key.
package credential

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"
)

// Password parameters: argon2id with the second recommendation of RFC 9106 (t=3, m=64 MiB). Records with weaker
// parameters are refused (CheckPassword).
const (
	ArgonTime      = 3
	ArgonMemoryKiB = 64 * 1024
	ArgonThreads   = 4
	MinPassword    = 12
	saltLen        = 16
	hashLen        = 32
)

// Errors.
var (
	ErrWeak    = errors.New("credential: the password hash is weaker than the minimum")
	ErrRecord  = errors.New("credential: the record can not be read or is for another user")
	ErrTooWeak = fmt.Errorf("credential: the password needs at least %d characters", MinPassword)
)

// HashPassword returns the argon2id hash of password with a new salt.
func HashPassword(password string, r io.Reader) (*raftv1.PasswordHash, error) {
	if len(password) < MinPassword {
		return nil, ErrTooWeak
	}
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, err
	}
	return &raftv1.PasswordHash{Time: ArgonTime, MemoryKib: ArgonMemoryKiB, Threads: ArgonThreads, Salt: salt,
		Hash: argon2.IDKey([]byte(password), salt, ArgonTime, ArgonMemoryKiB, ArgonThreads, hashLen)}, nil
}

// CheckPassword refuses a hash with weaker parameters than the minimum (the client makes the hash, plans/16).
func CheckPassword(h *raftv1.PasswordHash) error {
	if h.GetTime() < ArgonTime || h.GetMemoryKib() < ArgonMemoryKiB || h.GetThreads() < 1 || h.GetThreads() > 64 ||
		h.GetMemoryKib() > 1<<21 || h.GetTime() > 20 || len(h.GetSalt()) < saltLen || len(h.GetHash()) != hashLen {
		return ErrWeak
	}
	return nil
}

// VerifyPassword compares password with the hash in constant time.
func VerifyPassword(h *raftv1.PasswordHash, password string) bool {
	if CheckPassword(h) != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), h.GetSalt(), h.GetTime(), h.GetMemoryKib(), uint8(h.GetThreads()), hashLen)
	return subtle.ConstantTimeCompare(got, h.GetHash()) == 1
}

// TOTP parameters (RFC 6238 defaults that all authenticator apps support).
const (
	TOTPPeriod = 30 * time.Second
	totpDigits = 6
	seedLen    = 20
)

// NewTOTPSeed returns a new TOTP seed (160 bits).
func NewTOTPSeed(r io.Reader) ([]byte, error) {
	seed := make([]byte, seedLen)
	_, err := io.ReadFull(r, seed)
	return seed, err
}

// TOTPStep returns the time step of t.
func TOTPStep(t time.Time) uint64 { return uint64(t.Unix()) / uint64(TOTPPeriod/time.Second) }

// TOTPCode returns the code of the time step (RFC 4226 dynamic truncation, HMAC-SHA1).
func TOTPCode(seed []byte, step uint64) string {
	mac := hmac.New(sha1.New, seed)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

// VerifyTOTP checks code against the steps now-1, now and now+1 (clock differences). A step at or before
// lastStep is refused (replay, plans/13). It returns the accepted step.
func VerifyTOTP(seed []byte, code string, now time.Time, lastStep uint64) (uint64, bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	cur := TOTPStep(now)
	for _, step := range []uint64{cur - 1, cur, cur + 1} {
		if step > lastStep && subtle.ConstantTimeCompare([]byte(TOTPCode(seed, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// TOTPURI returns the otpauth URI for an authenticator app (QR code or manual entry).
func TOTPURI(seed []byte, issuer, account string) string {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed)
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
}

// Recovery codes: 10 codes of 80 random bits, shown once. Only their SHA-256 hashes are stored; 80 bits make a
// slow hash unnecessary.
const (
	RecoveryCodes = 10
	recoveryBytes = 10
)

var recoveryEncoding = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// NewRecoveryCodes returns new codes (XXXX-XXXX-XXXX-XXXX) and their hashes.
func NewRecoveryCodes(r io.Reader) ([]string, *raftv1.RecoveryCodes, error) {
	out := &raftv1.RecoveryCodes{}
	var codes []string
	for range RecoveryCodes {
		b := make([]byte, recoveryBytes)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, nil, err
		}
		c := recoveryEncoding.EncodeToString(b) // 16 characters
		code := c[0:4] + "-" + c[4:8] + "-" + c[8:12] + "-" + c[12:16]
		codes = append(codes, code)
		h := sha256.Sum256([]byte(normalizeRecovery(code)))
		out.Hashes = append(out.Hashes, h[:])
	}
	return codes, out, nil
}

func normalizeRecovery(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
}

// MatchRecovery returns the 1-based index of the code in the hashes, or 0. Codes in used (bit i-1 for index i) do
// not match.
func MatchRecovery(rc *raftv1.RecoveryCodes, code string, used uint32) uint32 {
	h := sha256.Sum256([]byte(normalizeRecovery(code)))
	var found uint32
	for i, x := range rc.GetHashes() {
		if subtle.ConstantTimeCompare(x, h[:]) == 1 && used&(1<<i) == 0 {
			found = uint32(i + 1)
		}
	}
	return found
}

// GenerateKey makes a credential key pair (X25519).
func GenerateKey() (pub, priv *[32]byte, err error) { return box.GenerateKey(rand.Reader) }

// Seal encrypts a secret to the credential key (anonymous sealed box).
func Seal(pub *[32]byte, s *raftv1.CredentialSecret) ([]byte, error) {
	b, err := proto.Marshal(s)
	if err != nil {
		return nil, err
	}
	return box.SealAnonymous(nil, b, pub, rand.Reader)
}

// Open decrypts a record and checks that it belongs to the user and the credential ID.
func Open(pub, priv *[32]byte, data []byte, userID, credentialID string) (*raftv1.CredentialSecret, error) {
	b, ok := box.OpenAnonymous(nil, data, pub, priv)
	if !ok {
		return nil, ErrRecord
	}
	s := &raftv1.CredentialSecret{}
	if err := proto.Unmarshal(b, s); err != nil || s.GetVersion() != 1 || s.GetUserId() != userID ||
		s.GetCredentialId() != credentialID {
		return nil, ErrRecord
	}
	return s, nil
}

// SealBytes encrypts data to the credential key (anonymous sealed box), for data that is not a credential record
// (the secret part of an OIDC challenge, plan 32).
func SealBytes(pub *[32]byte, data []byte) ([]byte, error) {
	return box.SealAnonymous(nil, data, pub, rand.Reader)
}

// OpenBytes decrypts the data of SealBytes.
func OpenBytes(pub, priv *[32]byte, data []byte) ([]byte, error) {
	b, ok := box.OpenAnonymous(nil, data, pub, priv)
	if !ok {
		return nil, ErrRecord
	}
	return b, nil
}

// PurposeBackupTarget is the purpose of the secret of a backup target (S-146).
const PurposeBackupTarget = "backup-target"

// sealedFor is the plaintext of SealFor: the purpose and the ID before the data, so that a value sealed for another
// purpose (a credential record, a secret of SealBytes) does not open as this one (S-146, SR-2026-12-05b).
func sealedFor(purpose, id string) []byte {
	return []byte("magrathea/v1/" + purpose + "\x00" + id + "\x00")
}

// SealFor encrypts data to the credential key for a purpose and an object ID.
func SealFor(pub *[32]byte, purpose, id string, data []byte) ([]byte, error) {
	return SealBytes(pub, append(sealedFor(purpose, id), data...))
}

// OpenFor decrypts the data of SealFor; a value of another purpose or ID is ErrRecord.
func OpenFor(pub, priv *[32]byte, data []byte, purpose, id string) ([]byte, error) {
	b, err := OpenBytes(pub, priv, data)
	if err != nil {
		return nil, err
	}
	head := sealedFor(purpose, id)
	if !bytes.HasPrefix(b, head) {
		return nil, ErrRecord
	}
	return b[len(head):], nil
}

// IdpRefreshID is the credential ID of the sealed refresh token of a user (plan 32 §2.6).
const IdpRefreshID = "idp-refresh"

// IdpSecretUser is the user ID of the sealed secret of an OIDC client (CredentialSecret; credential_id is the
// kind of the client).
func IdpSecretUser(idpID string) string { return "idp:" + idpID }
