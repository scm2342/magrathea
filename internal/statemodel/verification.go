package statemodel

import "crypto/sha256"

// VerificationCode is the code that the device and the approver compare (plans/03): Crockford base32 digits of
// SHA-256(nebula key || signing key). Short: 6 digits (30 bits) as XXX-XXX. Long (S-17, release 0.24, after the
// gate check/fixes-0.24): 8 digits (40 bits) as XXXX-XXXX, so that a search of keys for an equal code is 1024 times
// harder.
func VerificationCode(nebulaPub, signingPub []byte, long bool) string {
	const digits = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	sum := sha256.Sum256(append(append([]byte{}, nebulaPub...), signingPub...))
	n, bits := 6, 30
	if long {
		n, bits = 8, 40
	}
	var v uint64
	for _, b := range sum[:8] {
		v = v<<8 | uint64(b)
	}
	v >>= 64 - bits
	out := make([]byte, n+1)
	for i := n; i >= 0; i-- {
		if i == n/2 {
			out[i] = '-'
			continue
		}
		out[i] = digits[v&31]
		v >>= 5
	}
	return string(out)
}
