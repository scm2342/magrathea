// Spike S7-4 (plan 32): the size of a Nebula v2 certificate with N groups of the length L (names of Magrathea
// groups are DNS labels, at most 63 characters; a typical IdP group "vpn-engineering" has about 16).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
)

func main() {
	caPub, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	ca, err := (&cert.TBSCertificate{Version: cert.Version2, Name: "ca", IsCA: true, PublicKey: caPub,
		NotBefore: now, NotAfter: now.Add(time.Hour), Curve: cert.Curve_CURVE25519}).Sign(nil, cert.Curve_CURVE25519, caPriv)
	if err != nil {
		panic(err)
	}
	pub := make([]byte, 32)
	fmt.Println("groups  len  bytes")
	for _, l := range []int{16, 32, 63} {
		for _, n := range []int{2, 8, 16, 32, 48, 64, 128} {
			var groups []string
			for i := range n {
				g := fmt.Sprintf("g%03d-", i)
				groups = append(groups, g+strings.Repeat("x", l-len(g)))
			}
			c, err := (&cert.TBSCertificate{Version: cert.Version2, Name: "laptop.alice.home.internal",
				Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.16/16"), netip.MustParsePrefix("fd00::10/64")},
				Groups:   groups, PublicKey: pub, NotBefore: now, NotAfter: now.Add(time.Hour), Curve: cert.Curve_CURVE25519}).
				Sign(ca, cert.Curve_CURVE25519, caPriv)
			if err != nil {
				fmt.Printf("%6d %4d  error: %v\n", n, l, err)
				continue
			}
			b, _ := c.Marshal()
			fmt.Printf("%6d %4d  %5d\n", n, l, len(b))
		}
	}
}
