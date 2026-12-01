package statemodel

import (
	"crypto/sha256"
	"regexp"
	"testing"
)

// TestVerificationCode (S-17): the short code is the code of release 0.23 (30 bits, XXX-XXX); the long one has 40
// bits (XXXX-XXXX) and starts with the same bits.
func TestVerificationCode(t *testing.T) {
	neb, sig := make([]byte, 32), make([]byte, 32)
	neb[0], sig[5] = 7, 9
	// The code of release 0.23 (server.VerificationCode before S-17).
	old := func() string {
		const digits = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
		sum := sha256.Sum256(append(append([]byte{}, neb...), sig...))
		v := uint32(sum[0])<<22 | uint32(sum[1])<<14 | uint32(sum[2])<<6 | uint32(sum[3])>>2
		var out [7]byte
		for i := 6; i >= 0; i-- {
			if i == 3 {
				out[i] = '-'
				continue
			}
			out[i] = digits[v&31]
			v >>= 5
		}
		return string(out[:])
	}()
	if got := VerificationCode(neb, sig, false); got != old {
		t.Errorf("short: %s, want %s", got, old)
	}
	long := VerificationCode(neb, sig, true)
	if !regexp.MustCompile(`^[0-9A-Z]{4}-[0-9A-Z]{4}$`).MatchString(long) || long[:3] != old[:3] {
		t.Errorf("long: %s (short %s)", long, old)
	}
}
