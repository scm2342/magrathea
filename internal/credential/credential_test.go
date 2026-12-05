package credential

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

func TestPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery", rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery") || VerifyPassword(h, "correct horse batterY") {
		t.Error("verify")
	}
	if _, err := HashPassword("short", rand.Reader); err == nil {
		t.Error("short password accepted")
	}
	weak := proto.Clone(h).(*raftv1.PasswordHash)
	weak.MemoryKib = 1024
	if CheckPassword(weak) == nil || VerifyPassword(weak, "correct horse battery") {
		t.Error("weak parameters accepted")
	}
}

func TestTOTPRFC6238(t *testing.T) {
	seed := []byte("12345678901234567890")
	// RFC 6238 appendix B, SHA-1: T=59 s gives 94287082 (8 digits), thus 287082 with 6 digits.
	if got := TOTPCode(seed, TOTPStep(time.Unix(59, 0))); got != "287082" {
		t.Errorf("code %s", got)
	}
	if got := TOTPCode(seed, TOTPStep(time.Unix(1111111109, 0))); got != "081804" {
		t.Errorf("code %s", got)
	}
}

func TestVerifyTOTP(t *testing.T) {
	seed, _ := NewTOTPSeed(rand.Reader)
	now := time.Unix(1_800_000_000, 0)
	cur := TOTPStep(now)
	code := TOTPCode(seed, cur)
	step, ok := VerifyTOTP(seed, code, now, 0)
	if !ok || step != cur {
		t.Fatal("current code refused")
	}
	if _, ok := VerifyTOTP(seed, code, now, step); ok {
		t.Error("replay of the same step accepted")
	}
	if _, ok := VerifyTOTP(seed, TOTPCode(seed, cur-1), now, 0); !ok {
		t.Error("previous step refused (clock difference)")
	}
	if _, ok := VerifyTOTP(seed, TOTPCode(seed, cur-2), now, 0); ok {
		t.Error("old code accepted")
	}
	if !strings.HasPrefix(TOTPURI(seed, "Magrathea home", "alice"), "otpauth://totp/Magrathea%20home:alice?") {
		t.Error(TOTPURI(seed, "Magrathea home", "alice"))
	}
}

func TestRecovery(t *testing.T) {
	codes, rc, err := NewRecoveryCodes(rand.Reader)
	if err != nil || len(codes) != RecoveryCodes || len(codes[0]) != 19 {
		t.Fatal(codes, err)
	}
	if i := MatchRecovery(rc, strings.ToLower(strings.ReplaceAll(codes[3], "-", " ")), 0); i != 4 {
		t.Errorf("index %d", i)
	}
	if i := MatchRecovery(rc, codes[3], 1<<3); i != 0 {
		t.Error("used code matched")
	}
	if i := MatchRecovery(rc, "0000-0000-0000-0000", 0); i != 0 {
		t.Error("wrong code matched")
	}
}

func TestSeal(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s := &raftv1.CredentialSecret{Version: 1, UserId: "usr_a", CredentialId: "crd_1", Secret: &raftv1.CredentialSecret_TotpSeed{TotpSeed: []byte("x")}}
	ct, err := Seal(pub, s)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(pub, priv, ct, "usr_a", "crd_1"); err != nil || string(got.GetTotpSeed()) != "x" {
		t.Fatalf("Open: %v", err)
	}
	for _, c := range [][2]string{{"usr_b", "crd_1"}, {"usr_a", "crd_2"}} {
		if _, err := Open(pub, priv, ct, c[0], c[1]); err == nil {
			t.Errorf("record opened for %v", c)
		}
	}
	ct[len(ct)-1] ^= 1
	if _, err := Open(pub, priv, ct, "usr_a", "crd_1"); err == nil {
		t.Error("changed ciphertext opened")
	}
}

// TestSealFor (S-146, SR-2026-12-05b): a value sealed for a purpose and an ID opens only for them; a credential
// record or a value of SealBytes does not open as such a value.
func TestSealFor(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := SealFor(pub, PurposeBackupTarget, "bkt_1", []byte("the password"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := OpenFor(pub, priv, s, PurposeBackupTarget, "bkt_1"); err != nil || string(got) != "the password" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := OpenFor(pub, priv, s, PurposeBackupTarget, "bkt_2"); err == nil {
		t.Error("opened for another target")
	}
	rec, _ := Seal(pub, &raftv1.CredentialSecret{Version: 1, UserId: "usr_1", CredentialId: "crd_1"})
	plain, _ := SealBytes(pub, []byte("plain"))
	for _, other := range [][]byte{rec, plain} {
		if _, err := OpenFor(pub, priv, other, PurposeBackupTarget, "bkt_1"); err == nil {
			t.Error("opened a value of another purpose")
		}
	}
}
