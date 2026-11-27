// Command verify checks the signature of the spike keys (plan 28) as internal/sign does for
// ALGORITHM_ECDSA_P256_SHA256: an uncompressed P-256 point, SHA-256 of the message, an ASN.1 signature.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: verify <pub> <sig> <msg> (base64)")
		os.Exit(2)
	}
	var b [3][]byte
	for i := range b {
		v, err := base64.StdEncoding.DecodeString(os.Args[i+1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		b[i] = v
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "public key:", err)
		os.Exit(1)
	}
	sum := sha256.Sum256(b[2])
	if !ecdsa.VerifyASN1(pub, sum[:], b[1]) {
		fmt.Fprintln(os.Stderr, "the signature is not valid")
		os.Exit(1)
	}
	fmt.Println("the Keystore signature is valid for Magrathea (ECDSA P-256, SHA-256, ASN.1)")
}
