package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"google.golang.org/protobuf/proto"
)

// bridgeYAML is the Nebula configuration of a bridge identity from the node (a device configuration).
const bridgeYAML = `pki:
  disconnect_invalid: true
static_host_map:
  10.87.0.1:
    - vpn.example.com:4242
lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - 10.87.0.1
listen:
  host: '[::]'
  port: 0
firewall:
  outbound:
    - port: "22"
      proto: tcp
      host: laptop.alice.home.internal
      local_cidr: 10.99.0.2/32
  inbound: []
`

// fakeBridgeAPI records the calls of the bridge step; Renew issues with a test CA.
type fakeBridgeAPI struct {
	t       *testing.T
	ca      *pki.CA
	records []*signv1.WireGuardBridgeKeys
	signed  []*signv1.Signed
	renews  int
	name    string // the name in the certificate ("": the bridge ID)
	key     []byte // the key in the certificate (nil: the recorded key)
	reports [][]*apiv1.WireGuardContact
}

func (f *fakeBridgeAPI) ReportContacts(_ context.Context, id string, cs []*apiv1.WireGuardContact) error {
	if id != "wgb_1" {
		f.t.Errorf("contacts of bridge %s", id)
	}
	f.reports = append(f.reports, cs)
	return nil
}

func (f *fakeBridgeAPI) RecordKeys(_ context.Context, s *signv1.Signed) error {
	k := &signv1.WireGuardBridgeKeys{}
	if err := proto.Unmarshal(s.GetBody(), k); err != nil {
		return err
	}
	f.records, f.signed = append(f.records, k), append(f.signed, s)
	return nil
}

func (f *fakeBridgeAPI) Renew(_ context.Context, id string) ([]byte, error) {
	f.renews++
	name, key := f.name, f.key
	if name == "" {
		name = id
	}
	if key == nil {
		key = f.records[len(f.records)-1].GetNebulaPubkey()
	}
	c, err := f.ca.Issue(pki.HostCertRequest{Name: name, Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.40/16")},
		Groups: []string{"mg:wireguard-bridge"}, PublicKey: key, Lifetime: 24 * time.Hour}, time.Now())
	if err != nil {
		return nil, err
	}
	return c.MarshalPEM()
}

// TestBridgeKeys (plan 58 §9, ADR-0062): the agent makes both keys of a bridge once, keeps them, and encrypts them
// with nebula-key when the device keys are encrypted.
func TestBridgeKeys(t *testing.T) {
	plain := &bridgeKeys{dir: t.TempDir()}
	neb, wg, err := plain.publics("wgb_1")
	if err != nil {
		t.Fatal(err)
	}
	neb2, wg2, err := plain.publics("wgb_1")
	if err != nil || !bytes.Equal(neb, neb2) || wg != wg2 || len(neb) != 32 {
		t.Fatalf("the keys changed: %v", err)
	}
	for _, f := range []string{"wgb_1.wireguard.key", "wgb_1.nebula.key"} {
		if fi, err := os.Stat(filepath.Join(plain.dir, f)); err != nil || fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	// Only one key: both new.
	if err := os.Remove(filepath.Join(plain.dir, "wgb_1.nebula.key")); err != nil {
		t.Fatal(err)
	}
	if neb3, wg3, err := plain.publics("wgb_1"); err != nil || bytes.Equal(neb3, neb) || wg3 == wg {
		t.Errorf("one key missing: new keys expected (%v)", err)
	}

	wrap := bytes.Repeat([]byte{7}, 32)
	sdir := t.TempDir()
	ks, err := keystore.New(sdir, wrap)
	if err != nil {
		t.Fatal(err)
	}
	sealed := &bridgeKeys{dir: sdir, ks: ks}
	_, wgS, err := sealed.publics("wgb_2")
	if err != nil {
		t.Fatal(err)
	}
	// The file is encrypted (the plain key is not in it), and opens with the wrapping key.
	raw, err := os.ReadFile(filepath.Join(sdir, "wgb_2.wireguard.key.enc"))
	if err != nil {
		t.Fatal(err)
	}
	plainKey, err := ks.Read("wgb_2.wireguard.key.enc")
	if err != nil || bytes.Contains(raw, bytes.TrimSpace(plainKey)) {
		t.Fatalf("encrypted key: %v", err)
	}
	if _, wgS2, err := sealed.publics("wgb_2"); err != nil || wgS2 != wgS {
		t.Fatalf("the encrypted keys changed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sealed.dir, "wgb_2.wireguard.key")); err == nil {
		t.Error("a plain key next to the encrypted one")
	}
	if sealed.path("wgb_2", wgbridge.NebKeyExt) != filepath.Join(sealed.dir, "wgb_2.nebula.key.enc") {
		t.Error(sealed.path("wgb_2", wgbridge.NebKeyExt))
	}
}

// TestBridgeStep (plan 58 §9): the agent records new keys with a statement of the device key, gets the certificate
// of the identity when the bundle has the recorded keys, writes the files of the bridge into the generation, and
// refuses a certificate with another name or key.
func TestBridgeStep(t *testing.T) {
	dir := t.TempDir()
	a := newAgent(dir, nil)
	a.opt.Keys = FileKeys{Dir: filepath.Join(dir, "keys")}
	a.opt.WGBridgeStatusDir = t.TempDir() // hermetic: not the status files of this host
	_, signer, err := a.opt.Keys.Make("")
	if err != nil {
		t.Fatal(err)
	}
	a.sign = signer
	a.state = &State{DeviceID: "dev_1"}
	ca, err := pki.NewCA("test", 48*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := ca.Cert.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	br := &apiv1.WireGuardBridgeConfig{BridgeId: "wgb_1", Name: "home", ListenPort: 51820,
		Pools: []string{"10.99.0.0/24", "fd99::/64"}, NebulaConfig: []byte(bridgeYAML), Ip4: "10.87.0.40", Ip6: "fd00::40"}
	bundle := &apiv1.ConfigBundle{ConfigVersion: 1, NebulaConfig: []byte(bridgeYAML), CaBundle: caPEM,
		WireguardBridges: []*apiv1.WireGuardBridgeConfig{br}}
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	api := &fakeBridgeAPI{t: t, ca: ca}
	ctx := context.Background()

	// 1. No keys in the bundle: the agent makes them and records them, no certificate yet.
	if err := a.bridgeStep(ctx, api); err != nil {
		t.Fatal(err)
	}
	if len(api.records) != 1 || api.renews != 0 {
		t.Fatalf("records %d renews %d", len(api.records), api.renews)
	}
	rec := api.records[0]
	if rec.GetVersion() != 1 || rec.GetBridgeId() != "wgb_1" || rec.GetDeviceId() != "dev_1" ||
		len(rec.GetNebulaPubkey()) != 32 || rec.GetWireguardPubkey() == "" {
		t.Fatalf("statement %+v", rec)
	}
	pub := signer.Public()
	if err := sign.VerifyAll(sign.PurposeWireGuardBridge, api.signed[0], pub); err != nil {
		t.Fatalf("the statement is not signed by the device key: %v", err)
	}
	if err := sign.VerifyAll(sign.PurposeRotate, api.signed[0], pub); err == nil {
		t.Fatal("the statement verifies with another purpose")
	}
	if _, err := os.Stat(filepath.Join(dir, "current", "wgb_1.pb")); err == nil {
		t.Fatal("bridge files without the recorded keys")
	}

	// 2. The bundle has the recorded keys: the certificate, then a generation with the files of the bridge.
	br.NebulaPubkey, br.PublicKey = rec.GetNebulaPubkey(), rec.GetWireguardPubkey()
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	if err := a.bridgeStep(ctx, api); err != nil {
		t.Fatal(err)
	}
	if len(api.records) != 1 || api.renews != 1 {
		t.Fatalf("records %d renews %d", len(api.records), api.renews)
	}
	for _, f := range []string{"wgb_1.pb", "wgb_1.yml", "wgb_1.crt"} {
		if _, err := os.Stat(filepath.Join(dir, "current", f)); err != nil {
			t.Errorf("generation without %s: %v", f, err)
		}
	}
	yml, _ := os.ReadFile(filepath.Join(dir, "current", "wgb_1.yml"))
	for _, want := range []string{"dev: " + wgbridge.NebulaDev, filepath.Join(dir, "keys", "wgb_1.nebula.key"),
		filepath.Join(dir, "current", "wgb_1.crt")} {
		if !strings.Contains(string(yml), want) {
			t.Errorf("the identity configuration without %q:\n%s", want, yml)
		}
	}
	if strings.Contains(string(yml), "nebula.sock") {
		t.Errorf("the identity configuration has the control socket of the device:\n%s", yml)
	}

	// 3. A valid certificate: no call.
	if err := a.bridgeStep(ctx, api); err != nil || api.renews != 1 || len(api.records) != 1 {
		t.Fatalf("a second step: %v, renews %d", err, api.renews)
	}

	// 4. A certificate with another name or key is refused (a renewal is due again: no certificate yet).
	a.bridgeCerts.Delete("wgb_1")
	b2 := proto.Clone(bundle).(*apiv1.ConfigBundle)
	b2.WireguardBridges[0].BridgeId = "wgb_2"
	if _, err := a.writeGeneration(b2, certs{}); err != nil {
		t.Fatal(err)
	}
	if err := a.bridgeStep(ctx, api); err != nil { // new keys for wgb_2: recorded
		t.Fatal(err)
	}
	b2.WireguardBridges[0].NebulaPubkey = api.records[len(api.records)-1].GetNebulaPubkey()
	b2.WireguardBridges[0].PublicKey = api.records[len(api.records)-1].GetWireguardPubkey()
	if _, err := a.writeGeneration(b2, certs{}); err != nil {
		t.Fatal(err)
	}
	api.name = "wgb_1"
	if err := a.bridgeStep(ctx, api); err == nil || !strings.Contains(err.Error(), "name") {
		t.Errorf("a certificate with another name: %v", err)
	}
	api.name, api.key = "", bytes.Repeat([]byte{3}, 32)
	if err := a.bridgeStep(ctx, api); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Errorf("a certificate with another key: %v", err)
	}
	if _, ok := a.bridgeCerts.Load("wgb_2"); ok {
		t.Error("a refused certificate is kept")
	}

	// 5. The keys of a bridge that is not in the bundle any more are deleted; the other keys stay.
	keys := filepath.Join(dir, "keys")
	if _, err := os.Stat(filepath.Join(keys, "wgb_1.nebula.key")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the keys of wgb_1 after it left the bundle: %v", err)
	}
	if _, err := a.writeGeneration(&apiv1.ConfigBundle{ConfigVersion: 2, NebulaConfig: []byte(bridgeYAML),
		CaBundle: caPEM}, certs{}); err != nil {
		t.Fatal(err)
	}
	if err := a.bridgeStep(ctx, api); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(keys, "wgb_*"))
	if len(left) != 0 {
		t.Errorf("bridge keys without a bridge: %v", left)
	}
	if !a.opt.Keys.Complete("") {
		t.Error("the keys of the device were deleted")
	}

	// 6. A device without the key files of Linux has no bridges.
	if _, err := a.writeGeneration(bundle, certs{}); err != nil {
		t.Fatal(err)
	}
	a.opt.Keys = nil
	if err := a.bridgeStep(ctx, api); !errors.Is(err, errNoBridgeKeys) {
		t.Errorf("no key files: %v", err)
	}
}

// TestBridgeContacts (plan 58 §6): the agent reports the last handshakes from the status file of a bridge: only the
// peers of the bridge, only a fresh status file, and a peer again only when its handshake is newer by
// contactEvery.
func TestBridgeContacts(t *testing.T) {
	dir := t.TempDir()
	a := newAgent(dir, nil)
	now := time.UnixMilli(1_800_000_000_000)
	a.opt.Now = func() time.Time { return now }
	a.opt.WGBridgeStatusDir = t.TempDir()
	br := &apiv1.WireGuardBridgeConfig{BridgeId: "wgb_1", Peers: []*apiv1.WireGuardPeerConfig{{Id: "wgp_1"},
		{Id: "wgp_2"}}}
	status := func(at time.Time, peers ...wgbridge.PeerReport) {
		t.Helper()
		b, _ := json.Marshal(wgbridge.Status{BridgeID: "wgb_1", TimeMs: at.UnixMilli(), Peers: peers})
		if err := os.WriteFile(filepath.Join(a.opt.WGBridgeStatusDir, "wgb_1.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	api := &fakeBridgeAPI{t: t}
	ctx := context.Background()
	hs := now.Add(-time.Minute).UnixMilli()
	// No status file: nothing.
	if err := a.bridgeContacts(ctx, api, br); err != nil || len(api.reports) != 0 {
		t.Fatalf("no status file: %v %d", err, len(api.reports))
	}
	// A stale status file: nothing.
	status(now.Add(-10*time.Minute), wgbridge.PeerReport{ID: "wgp_1", HandshakeMs: hs})
	if err := a.bridgeContacts(ctx, api, br); err != nil || len(api.reports) != 0 {
		t.Fatalf("a stale status file: %v %d", err, len(api.reports))
	}
	// Only the peers of the bridge with a handshake.
	status(now, wgbridge.PeerReport{ID: "wgp_1", HandshakeMs: hs}, wgbridge.PeerReport{ID: "wgp_2"},
		wgbridge.PeerReport{ID: "wgp_9", HandshakeMs: hs})
	if err := a.bridgeContacts(ctx, api, br); err != nil {
		t.Fatal(err)
	}
	if len(api.reports) != 1 || len(api.reports[0]) != 1 || api.reports[0][0].GetPeerId() != "wgp_1" ||
		api.reports[0][0].GetHandshakeMs() != hs {
		t.Fatalf("reports: %v", api.reports)
	}
	// The same handshake, and one that is only a little newer: not again.
	now = now.Add(time.Minute)
	status(now, wgbridge.PeerReport{ID: "wgp_1", HandshakeMs: hs + 60_000})
	if err := a.bridgeContacts(ctx, api, br); err != nil || len(api.reports) != 1 {
		t.Fatalf("a report too early: %v %v", err, api.reports)
	}
	now = now.Add(contactEvery)
	status(now, wgbridge.PeerReport{ID: "wgp_1", HandshakeMs: now.UnixMilli()})
	if err := a.bridgeContacts(ctx, api, br); err != nil || len(api.reports) != 2 {
		t.Fatalf("no second report: %v %v", err, api.reports)
	}
}
