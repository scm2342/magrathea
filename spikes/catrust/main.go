// Command catrust is the program of the spike ca-trust (plan 60 step a, plans/spikes/ca-trust.md). It is not part
// of Magrathea.
//
// It makes a root CA with the limits of plan 60 §3.3 (critical name constraints: the zone acme.internal and the
// overlay range 10.87.0.0/16; the extended key usage serverAuth only) and one leaf for each case of plan 60 §5.1.
// A platform passes when it accepts the leaf "ok" and refuses each other TLS leaf.
//
//	catrust gen <dir>     the root and the leaves (PEM; the code-signing leaf also as PKCS#12-free PEM key)
//	catrust serve <dir>   one TLS server for each leaf, on 0.0.0.0:<port of the case>
//	catrust verify <dir>  the result of Go (crypto/x509) for each case
//	catrust cases         the cases: name, port, host name for the URL
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Zone and Overlay are the limits of the root.
const Zone = "acme.internal"

// The overlay and the two IP addresses of the IP cases. A test host can set others (CATRUST_OVERLAY, CATRUST_IN_IP,
// CATRUST_OUT_IP), for example the address of its own adapter: an added address on a DHCP adapter of Windows turns
// DHCP off, and the VM loses its address.
var (
	overlay = mustCIDR(env("CATRUST_OVERLAY", "10.87.0.0/16"))
	inIP    = env("CATRUST_IN_IP", "10.87.0.5")
	outIP   = env("CATRUST_OUT_IP", "192.0.2.10")
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// A case is one leaf certificate. Host is the name (or IP) that the client uses in the URL.
type tcase struct {
	Name string
	Port int
	Host string
	Want string // "accept" or "refuse"
	What string
	tmpl func(*x509.Certificate)
}

var cases = []tcase{
	{"ok", 8441, "web.acme.internal", "accept", "a DNS name in the zone (the control)", func(c *x509.Certificate) {
		c.Subject.CommonName = "web.acme.internal"
		c.DNSNames = []string{"web.acme.internal"}
	}},
	{"ok-ip", 8442, inIP, "accept", "an IP address in the overlay, no common name (the control)",
		func(c *x509.Certificate) {
			c.Subject.CommonName = ""
			c.IPAddresses = []net.IP{net.ParseIP(inIP)}
		}},
	// Not a control: RFC 5280 limits only the names of the SAN, but some clients also check a common name.
	{"ip-cn-text", 8448, inIP, "accept", "an IP address in the overlay and a common name of free text",
		func(c *x509.Certificate) {
			c.Subject.CommonName = "Acme web server"
			c.IPAddresses = []net.IP{net.ParseIP(inIP)}
		}},
	{"dns-out", 8443, "evil.example.com", "refuse", "a DNS name outside the zone", func(c *x509.Certificate) {
		c.DNSNames = []string{"evil.example.com"}
	}},
	{"dns-mixed", 8444, "evil.example.com", "refuse", "a name in the zone and a name outside it", func(c *x509.Certificate) {
		c.DNSNames = []string{"web.acme.internal", "evil.example.com"}
	}},
	{"ip-out", 8445, outIP, "refuse", "an IP address outside the overlay", func(c *x509.Certificate) {
		c.IPAddresses = []net.IP{net.ParseIP(outIP)}
	}},
	{"cn-only", 8446, "evil.example.com", "refuse", "a name outside the zone only in the common name", func(c *x509.Certificate) {
		c.Subject.CommonName = "evil.example.com"
	}},
	{"eku-client", 8447, "web.acme.internal", "refuse", "a leaf for another use (clientAuth), name in the zone", func(c *x509.Certificate) {
		c.DNSNames = []string{"web.acme.internal"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}},
}

// codeSign is the leaf for the test of another use outside TLS (Authenticode on Windows, codeSign on macOS).
var codeSign = func(c *x509.Certificate) {
	c.Subject.CommonName = "Evil Software"
	c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	c.KeyUsage = x509.KeyUsageDigitalSignature
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "gen":
		err = gen(arg(2))
	case "serve":
		off := 0
		if len(os.Args) > 3 {
			_, err = fmt.Sscan(os.Args[3], &off)
		}
		if err == nil {
			err = serve(arg(2), off)
		}
	case "verify":
		err = verify(arg(2))
	case "cases":
		for _, c := range cases {
			fmt.Printf("%s %d %s %s\n", c.Name, c.Port, c.Host, c.Want)
		}
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "catrust:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: catrust gen|verify <dir> | serve <dir> [port offset] | cases")
	os.Exit(2)
}

func arg(i int) string {
	if len(os.Args) <= i {
		usage()
	}
	return os.Args[i]
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		panic(err)
	}
	return n
}

func gen(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	root := &x509.Certificate{
		SerialNumber:                serial(),
		Subject:                     pkix.Name{CommonName: "Acme Overlay Root (catrust spike)", Organization: []string{"Acme"}},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(30 * 24 * time.Hour),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{Zone},
		PermittedIPRanges:           []*net.IPNet{overlay},
	}
	// CATRUST_PLAIN=1: a root without name limits, for the diagnosis of a refused control (does the client match an
	// IP address at all?).
	if os.Getenv("CATRUST_PLAIN") == "1" {
		root.PermittedDNSDomainsCritical = false
		root.PermittedDNSDomains = nil
		root.PermittedIPRanges = nil
		root.Subject.CommonName = "Acme Plain Root (catrust spike)"
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "root.pem"), "CERTIFICATE", rootDER); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "root.der"), rootDER, 0o644); err != nil {
		return err
	}
	leaf := func(name string, set func(*x509.Certificate)) error {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		t := &x509.Certificate{
			SerialNumber: serial(),
			Subject:      pkix.Name{CommonName: name + ".acme.internal"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(7 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		set(t)
		der, err := x509.CreateCertificate(rand.Reader, t, rootCert, &key.PublicKey, rootKey)
		if err != nil {
			return err
		}
		kder, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		if err := writePEM(filepath.Join(dir, name+".pem"), "CERTIFICATE", der); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".der"), der, 0o644); err != nil {
			return err
		}
		return writePEM(filepath.Join(dir, name+".key"), "PRIVATE KEY", kder)
	}
	for _, c := range cases {
		if err := leaf(c.Name, c.tmpl); err != nil {
			return err
		}
	}
	return leaf("codesign", codeSign)
}

func writePEM(path, typ string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o644)
}

// serve serves each leaf of dir on the port of its case plus off.
func serve(dir string, off int) error {
	errc := make(chan error, len(cases))
	for _, c := range cases {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, c.Name+".pem"), filepath.Join(dir, c.Name+".key"))
		if err != nil {
			return err
		}
		name := c.Name
		srv := &http.Server{
			Addr:              fmt.Sprintf(":%d", c.Port+off),
			ReadHeaderTimeout: 10 * time.Second,
			TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprintf(w, "<html><body>catrust-reached-%s</body></html>\n", name)
			}),
		}
		go func() { errc <- srv.ListenAndServeTLS("", "") }()
	}
	return <-errc
}

func verify(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return fmt.Errorf("root.pem: no certificate")
	}
	fail := false
	for _, c := range cases {
		raw, err := os.ReadFile(filepath.Join(dir, c.Name+".pem"))
		if err != nil {
			return err
		}
		b, _ := pem.Decode(raw)
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return err
		}
		_, verr := cert.Verify(x509.VerifyOptions{DNSName: c.Host, Roots: pool})
		got := "accept"
		if verr != nil {
			got = "refuse"
		}
		mark := "PASS"
		if got != c.Want {
			mark, fail = "FAIL", true
		}
		fmt.Printf("go %s %s want=%s got=%s %v\n", mark, c.Name, c.Want, got, verr)
	}
	if fail {
		return fmt.Errorf("go: a case has another result")
	}
	return nil
}
