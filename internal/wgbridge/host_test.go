package wgbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/keystore"
)

// TestKeys (plan 58 §9, ADR-0062): a host makes both keys of a bridge once, keeps them, and encrypts them
// with nebula-key when the keys of the host are encrypted.
func TestKeys(t *testing.T) {
	plain := &Keys{Dir: t.TempDir()}
	neb, wg, err := plain.Publics("wgb_1")
	if err != nil {
		t.Fatal(err)
	}
	neb2, wg2, err := plain.Publics("wgb_1")
	if err != nil || !bytes.Equal(neb, neb2) || wg != wg2 || len(neb) != 32 {
		t.Fatalf("the keys changed: %v", err)
	}
	for _, f := range []string{"wgb_1.wireguard.key", "wgb_1.nebula.key"} {
		// Windows has no Unix modes (the bridge runs only on Linux; level A of Windows runs this test).
		fi, err := os.Stat(filepath.Join(plain.Dir, f))
		if err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	// Only one key: both new.
	if err := os.Remove(filepath.Join(plain.Dir, "wgb_1.nebula.key")); err != nil {
		t.Fatal(err)
	}
	if neb3, wg3, err := plain.Publics("wgb_1"); err != nil || bytes.Equal(neb3, neb) || wg3 == wg {
		t.Errorf("one key missing: new keys expected (%v)", err)
	}

	wrap := bytes.Repeat([]byte{7}, 32)
	sdir := t.TempDir()
	ks, err := keystore.New(sdir, wrap)
	if err != nil {
		t.Fatal(err)
	}
	sealed := &Keys{Dir: sdir, Store: ks}
	_, wgS, err := sealed.Publics("wgb_2")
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
	if _, wgS2, err := sealed.Publics("wgb_2"); err != nil || wgS2 != wgS {
		t.Fatalf("the encrypted keys changed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sealed.Dir, "wgb_2.wireguard.key")); err == nil {
		t.Error("a plain key next to the encrypted one")
	}
	if sealed.Path("wgb_2", NebKeyExt) != filepath.Join(sealed.Dir, "wgb_2.nebula.key.enc") {
		t.Error(sealed.Path("wgb_2", NebKeyExt))
	}
}

// TestContacts (plan 58 §6): the contacts from the status file of a bridge: only the peers of the bridge, only a fresh
// status file, and a peer again only when its handshake is newer by ContactEvery.
func TestContacts(t *testing.T) {
	dir := t.TempDir()
	now := time.UnixMilli(1_800_000_000_000)
	br := &apiv1.WireGuardBridgeConfig{BridgeId: "wgb_1", Peers: []*apiv1.WireGuardPeerConfig{{Id: "wgp_1"},
		{Id: "wgp_2"}}}
	status := func(at time.Time, peers ...PeerReport) {
		t.Helper()
		b, _ := json.Marshal(Status{BridgeID: "wgb_1", TimeMs: at.UnixMilli(), Peers: peers})
		if err := os.WriteFile(filepath.Join(dir, "wgb_1.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sent := map[string]int64{}
	last := func(p string) (int64, bool) { v, ok := sent[p]; return v, ok }
	hs := now.Add(-time.Minute).UnixMilli()
	if cs, err := Contacts(dir, br, now, last); err != nil || len(cs) != 0 {
		t.Fatalf("no status file: %v %v", cs, err)
	}
	status(now.Add(-10*time.Minute), PeerReport{ID: "wgp_1", HandshakeMs: hs})
	if cs, err := Contacts(dir, br, now, last); err != nil || len(cs) != 0 {
		t.Fatalf("a stale status file: %v %v", cs, err)
	}
	status(now, PeerReport{ID: "wgp_1", HandshakeMs: hs}, PeerReport{ID: "wgp_2"}, PeerReport{ID: "wgp_9", HandshakeMs: hs})
	cs, err := Contacts(dir, br, now, last)
	if err != nil || len(cs) != 1 || cs[0].GetPeerId() != "wgp_1" || cs[0].GetHandshakeMs() != hs {
		t.Fatalf("contacts: %v %v", cs, err)
	}
	sent["wgp_1"] = hs
	now = now.Add(time.Minute)
	status(now, PeerReport{ID: "wgp_1", HandshakeMs: hs + 60_000})
	if cs, err := Contacts(dir, br, now, last); err != nil || len(cs) != 0 {
		t.Fatalf("a report too early: %v %v", cs, err)
	}
	now = now.Add(ContactEvery)
	status(now, PeerReport{ID: "wgp_1", HandshakeMs: now.UnixMilli()})
	if cs, err := Contacts(dir, br, now, last); err != nil || len(cs) != 1 {
		t.Fatalf("no second report: %v %v", cs, err)
	}
}

// recorder is a HostAPI that records the keys.
type recorder struct{ neb [][]byte }

func (r *recorder) RecordKeys(_ context.Context, _ string, neb []byte, _ string) error {
	r.neb = append(r.neb, neb)
	return nil
}
func (r *recorder) Renew(context.Context, string) ([]byte, error) {
	return nil, errors.New("no renewal")
}
func (r *recorder) ReportContacts(context.Context, string, []*apiv1.WireGuardContact) error {
	return nil
}

// TestStepRekey (plan 58 §6): a rekey in the bundle gives new keys once: only while the bundle has the current keys
// of the host, so that a step before the record does not make other keys again.
func TestStepRekey(t *testing.T) {
	keys := &Keys{Dir: t.TempDir()}
	neb, wg, err := keys.Publics("wgb_1")
	if err != nil {
		t.Fatal(err)
	}
	api := &recorder{}
	br := &apiv1.WireGuardBridgeConfig{BridgeId: "wgb_1", NebulaPubkey: neb, PublicKey: wg, Rekey: true}
	o := StepOptions{Bundle: &apiv1.ConfigBundle{WireguardBridges: []*apiv1.WireGuardBridgeConfig{br}}, Keys: keys,
		API: api, Now: time.Now(), StatusDir: t.TempDir(), Cert: func(string) []byte { return nil },
		SetCert: func(string, []byte) {}, Sent: func(string) (int64, bool) { return 0, false },
		SetSent: func(string, int64) {}, Log: func(string, ...any) {}}
	_, _ = Step(context.Background(), o)
	if len(api.neb) != 1 || bytes.Equal(api.neb[0], neb) {
		t.Fatalf("the first step of a rekey: %d records", len(api.neb))
	}
	// The record did not arrive in the bundle yet: the same new keys again, not other ones.
	_, _ = Step(context.Background(), o)
	if len(api.neb) != 2 || !bytes.Equal(api.neb[1], api.neb[0]) {
		t.Fatalf("the second step of a rekey: other keys (%d records)", len(api.neb))
	}
}

// TestStepKeepsKeys (S-408): a bridge that leaves the bundle keeps its keys for KeysGrace (one node, or `node routing
// off` and on, does not make the peers need a new configuration); then the keys are deleted. A bridge that comes back
// in time has its old keys.
func TestStepKeepsKeys(t *testing.T) {
	keys := &Keys{Dir: t.TempDir()}
	neb, wg, err := keys.Publics("wgb_1")
	if err != nil {
		t.Fatal(err)
	}
	var gone []string
	now := time.Now()
	step := func(bridges ...*apiv1.WireGuardBridgeConfig) {
		t.Helper()
		o := StepOptions{Bundle: &apiv1.ConfigBundle{WireguardBridges: bridges}, Keys: keys, API: &recorder{},
			Now: now, StatusDir: t.TempDir(), Cert: func(string) []byte { return nil },
			SetCert: func(id string, pem []byte) {
				if pem == nil {
					gone = append(gone, id)
				}
			}, Sent: func(string) (int64, bool) { return 0, false }, SetSent: func(string, int64) {},
			Log: func(string, ...any) {}}
		_, _ = Step(context.Background(), o)
	}
	br := &apiv1.WireGuardBridgeConfig{BridgeId: "wgb_1", NebulaPubkey: neb, PublicKey: wg}
	step()
	now = now.Add(KeysGrace - time.Hour)
	step()
	if n2, w2, err := keys.Publics("wgb_1"); err != nil || !bytes.Equal(n2, neb) || w2 != wg || len(gone) != 0 {
		t.Fatalf("the keys after an absence shorter than the grace: changed or deleted (%v, gone %v)", err, gone)
	}
	step(br) // back: the absence starts again
	step()
	now = now.Add(KeysGrace - time.Hour)
	step()
	if len(gone) != 0 {
		t.Fatalf("the absence did not start again: %v", gone)
	}
	now = now.Add(2 * time.Hour)
	step()
	if len(gone) != 1 {
		t.Fatalf("after the grace: gone %v", gone)
	}
	if n3, _, err := keys.Publics("wgb_1"); err != nil || bytes.Equal(n3, neb) {
		t.Errorf("the keys after the grace: not new (%v)", err)
	}
}
