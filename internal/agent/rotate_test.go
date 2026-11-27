package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/sign"
)

// age makes the keys of the agent in dir older than the rotation time.
func age(t *testing.T, a *Agent) {
	t.Helper()
	a.state.KeysCreatedMs = time.Now().Add(-400 * 24 * time.Hour).UnixMilli()
	if err := a.saveState(); err != nil {
		t.Fatal(err)
	}
}

// stepWait limits the long-poll of a step. The first step after the rotation gets a new configuration at once (a
// new certificate and blocklist); the limit is for the compile on a loaded machine (the test failed with 300 ms in a
// parallel run of all packages). The second step has no new configuration: its long-poll ends after stepWait.
const stepWait = 5 * time.Second

func TestKeyRotation(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1, Registry: reg})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if a.state.KeysCreatedMs == 0 || a.rotationDue() {
		t.Fatalf("new keys: created %d, due %v", a.state.KeysCreatedMs, a.rotationDue())
	}
	oldKey, _ := os.ReadFile(filepath.Join(dir, "keys", "signing.key"))
	oldHost := readCert(t, filepath.Join(dir, "current", "host.crt"))

	age(t, a)
	c := a.newClient()
	if err := a.Step(ctx, c, stepWait); err != nil {
		t.Fatalf("step with rotation: %v", err)
	}
	newKey, _ := os.ReadFile(filepath.Join(dir, "keys", "signing.key"))
	host := readCert(t, filepath.Join(dir, "current", "host.crt"))
	if bytes.Equal(oldKey, newKey) || a.state.KeyEpoch != 1 || a.rotationDue() {
		t.Fatalf("after the rotation: epoch %d, due %v", a.state.KeyEpoch, a.rotationDue())
	}
	if bytes.Equal(host.PublicKey(), oldHost.PublicKey()) || host.Name() != oldHost.Name() {
		t.Errorf("host certificate after the rotation: %s", host.Name())
	}
	if _, err := os.Stat(filepath.Join(dir, "keys", "next")); err == nil {
		t.Error("keys/next is still there")
	}
	// The same client works with the new key, and the old certificates are on the blocklist.
	if err := a.Step(ctx, c, stepWait); err != nil {
		t.Fatalf("step after the rotation: %v", err)
	}
	if fp, _ := oldHost.Fingerprint(); !containsHex(a.currentBundle().GetBlocklist(), fp) {
		t.Error("the old operational certificate is not on the blocklist")
	}
	wantMetrics(t, reg, `magrathea_agent_key_rotations_total{result="ok"} 1`)

	// The answer to a rotation is lost: the node applied it, the agent still has the keys in keys/next/.
	next := filepath.Join(dir, "keys", "next")
	nebPub, signer, err := FileKeys{Dir: filepath.Join(dir, "keys")}.Make(SlotNext)
	if err != nil {
		t.Fatal(err)
	}
	if err := generation.WriteFileAtomic(filepath.Join(next, "epoch"), []byte("2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rot, _ := sign.SignMessage(sign.PurposeRotate, &signv1.RotateDeviceKeys{Version: 1, DeviceId: a.state.DeviceID, KeyEpoch: 2,
		NewNebulaPubkey: nebPub, NewSigningPubkey: signer.Public().Key, TimeMs: time.Now().UnixMilli()}, a.signer(), signer)
	if err := c.agentCall(ctx, func(ctx context.Context, s apiv1connect.AgentServiceClient) error {
		_, err := s.RotateKeys(ctx, connect.NewRequest(&apiv1.RotateKeysRequest{Rotation: rot}))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.Step(ctx, c, stepWait); err != nil {
		t.Fatalf("step after the lost answer: %v", err)
	}
	if a.state.KeyEpoch != 2 || !bytes.Equal(a.signer().Public().Key, signer.Public().Key) {
		t.Errorf("epoch %d after the lost answer", a.state.KeyEpoch)
	}
	if h := readCert(t, filepath.Join(dir, "current", "host.crt")); !bytes.Equal(h.PublicKey(), nebPub) {
		t.Error("the host certificate is not for the new Nebula key")
	}

	// The agent stopped after the Nebula key was moved, before the signing key and the state: Load completes the
	// rotation.
	_, signer, err = FileKeys{Dir: filepath.Join(dir, "keys")}.Make(SlotNext)
	if err != nil {
		t.Fatal(err)
	}
	_ = generation.WriteFileAtomic(filepath.Join(next, "epoch"), []byte("3\n"), 0o600)
	if err := os.Rename(filepath.Join(next, "nebula.key"), filepath.Join(dir, "keys", "nebula.key")); err != nil {
		t.Fatal(err)
	}
	b := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	if b.state.KeyEpoch != 3 || !bytes.Equal(b.signer().Public().Key, signer.Public().Key) {
		t.Errorf("epoch %d after the load, want 3 and the new signing key", b.state.KeyEpoch)
	}
	if _, err := os.Stat(next); err == nil {
		t.Error("keys/next is still there after the load")
	}
}

func containsHex(list [][]byte, fp string) bool {
	for _, b := range list {
		if hexString(b) == fp {
			return true
		}
	}
	return false
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}
