package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

// TestUpCertEnded: `up` on a device that was off for longer than its certificate starts the agent also without Nebula
// (Nebula refuses an ended certificate, and only the agent changes to the bootstrap certificate).
func TestUpCertEnded(t *testing.T) {
	home := t.TempDir()
	d, err := openUserDir(home, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	p := newUpPaths(home)
	gen := filepath.Join(p.dir, "generations", "1")
	if err := os.MkdirAll(gen, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("generations/1", filepath.Join(p.dir, "current")); err != nil {
		t.Fatal(err)
	}
	n := &upNebula{p: p, d: d}
	now := time.Now().Truncate(time.Second)
	if n.certEnded(now) {
		t.Error("ended without a certificate")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := (&cert.TBSCertificate{Version: cert.Version2, Name: "test", IsCA: true, NotBefore: now.Add(-time.Hour),
		NotAfter: now, PublicKey: pub, Curve: cert.Curve_CURVE25519,
		Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.0/16")}}).Sign(nil, cert.Curve_CURVE25519, key)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := c.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gen, "host.crt"), pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if n.certEnded(now.Add(-time.Minute)) {
		t.Error("ended before its end")
	}
	if !n.certEnded(now.Add(time.Second)) {
		t.Error("not ended after its end")
	}
}
