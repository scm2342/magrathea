package mobile

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
)

// expire replaces the certificates of the current generation (the files, for example operational.crt and host.crt)
// with an expired copy: the same name, networks, groups and public key, signed by a CA of the test. Nebula refuses
// an expired host certificate before it checks the CA.
func expire(t *testing.T, dir, from string, files ...string) {
	t.Helper()
	cur := filepath.Join(dir, "current")
	pemBytes, err := os.ReadFile(filepath.Join(cur, from))
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var caPub, caKey []byte
	switch c.Curve() {
	case cert.Curve_P256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if caPub, err = k.PublicKey.Bytes(); err != nil { // the uncompressed point, as Nebula
			t.Fatal(err)
		}
		if caKey, err = k.Bytes(); err != nil { // the raw scalar for ecdsa.ParseRawPrivateKey
			t.Fatal(err)
		}
	default:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		caPub, caKey = pub, priv
	}
	ca, err := (&cert.TBSCertificate{Version: cert.Version2, Name: "test CA", IsCA: true, Curve: c.Curve(),
		NotBefore: now.Add(-72 * time.Hour), NotAfter: now.Add(72 * time.Hour), PublicKey: caPub}).Sign(nil, c.Curve(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	old, err := (&cert.TBSCertificate{Version: cert.Version2, Name: c.Name(), Networks: c.Networks(), Groups: c.Groups(),
		Curve: c.Curve(), PublicKey: c.PublicKey(), NotBefore: now.Add(-48 * time.Hour),
		NotAfter: now.Add(-24 * time.Hour)}).Sign(ca, c.Curve(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	out, err := old.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(cur, f), out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func hostCertValid(t *testing.T, dir string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "current", "host.crt"))
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(b)
	return err == nil && !c.Expired(time.Now())
}

// TestStartWithExpiredCertificate (bug report of 2026-12-01): on Android the control loop runs only while the VPN is
// on. After a longer time with the VPN off, the operational certificate is expired; Start must renew it through the
// underlay (or install the bootstrap certificate) before Nebula starts, else Nebula refuses the certificate and the
// device can not connect again without a new join.
func TestStartWithExpiredCertificate(t *testing.T) {
	joinText, stop := startNodeStop(t)
	p := newFakePlatform(t)
	dir := t.TempDir()
	c := NewCore(dir, p)
	c.factory = func(int) overlay.DeviceFactory {
		return func(_ *config.C, _ *slog.Logger, nets []netip.Prefix, _ int) (overlay.Device, error) {
			return &fakeDevice{nets: nets, closed: make(chan struct{})}, nil
		}
	}
	peek, err := c.Peek(joinText)
	if err != nil {
		t.Fatal(err)
	}
	var info joinInfo
	if err := json.Unmarshal([]byte(peek), &info); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if _, err = c.Join(joinText, "phone", info.Fingerprint); err == nil {
			break
		}
		if !strings.Contains(err.Error(), "(no report)") || time.Now().After(deadline) {
			t.Fatalf("join: %v", err)
		}
	}

	// 1. The node answers: Start renews the operational certificate, then Nebula starts.
	expire(t, dir, "operational.crt", "operational.crt", "host.crt")
	if err := c.Start(42); err != nil {
		t.Fatalf("start with an expired operational certificate: %v", err)
	}
	if !c.neb.running() || !hostCertValid(t, dir) {
		t.Fatal("Nebula does not run with a valid certificate after the renewal")
	}
	// Release 0.28 (plan 36): "Reconnect" of a peer without a tunnel gives a clear error.
	if _, err := c.CloseTunnel("nobody"); err == nil || !strings.Contains(err.Error(), `no tunnel to "nobody"`) {
		t.Errorf("CloseTunnel of an unknown peer: %v", err)
	}
	c.Stop()
	if _, err := c.CloseTunnel("nobody"); err == nil || !strings.Contains(err.Error(), "Connect first") {
		t.Errorf("CloseTunnel without the core: %v", err)
	}

	// 2. No node answers: Start installs the bootstrap certificate (the same fallback as the control loop).
	stop()
	expire(t, dir, "operational.crt", "operational.crt", "host.crt")
	if err := c.Start(43); err != nil {
		t.Fatalf("start without a node: %v", err)
	}
	host, _ := os.ReadFile(filepath.Join(dir, "current", "host.crt"))
	boot, _ := os.ReadFile(filepath.Join(dir, "current", "bootstrap.crt"))
	if !c.neb.running() || string(host) != string(boot) {
		t.Fatal("Nebula does not run with the bootstrap certificate")
	}
	c.Stop()

	// 3. The bootstrap certificate is expired too, and no node answers: a clear message, not the error of Nebula.
	expire(t, dir, "operational.crt", "operational.crt", "host.crt")
	expire(t, dir, "bootstrap.crt", "bootstrap.crt")
	err = c.Start(44)
	if err == nil || !strings.Contains(err.Error(), "join again") {
		t.Fatalf("start with all certificates expired: %v", err)
	}
	if c.neb.running() {
		t.Fatal("Nebula runs")
	}
}
