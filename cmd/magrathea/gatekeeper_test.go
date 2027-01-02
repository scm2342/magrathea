//go:build !magrathea_agent

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/pkg/deviceproof"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

// fakeGatekeeper records the sent verdicts; diff is the difference of the check on the other node.
type fakeGatekeeper struct {
	evil  string // S-681: a control sequence of a false server node in each text
	sent  []*signv1.GatekeeperVerdict
	diff  []string
	pin   string
	chain []byte
}

func (f *fakeGatekeeper) Pin() string { return f.pin }

func (f *fakeGatekeeper) Info(context.Context) (*apiv1.GetGatekeeperResponse, error) {
	return &apiv1.GetGatekeeperResponse{Id: "gtk_1" + f.evil, Name: "wonko" + f.evil,
		ScopeKind: "group" + f.evil, ScopeName: "managed" + f.evil, Mode: "verdict" + f.evil, Paused: true, LastTimeMs: 1}, nil
}

func (f *fakeGatekeeper) Verdicts(context.Context, []string) (*apiv1.ListVerdictsResponse, error) {
	return &apiv1.ListVerdictsResponse{Verdicts: []*apiv1.VerdictRecord{{DeviceId: "dev_a" + f.evil,
		State: "restrict" + f.evil, Reason: "no-agent" + f.evil, Text: "The agent is missing." + f.evil, Result: "applied" + f.evil, Cause: true, TimeMs: 1}}}, nil
}

func (f *fakeGatekeeper) Scope(context.Context) ([]*apiv1.ScopeDevice, error) {
	return []*apiv1.ScopeDevice{{DeviceId: "dev_a" + f.evil, Name: "laptop" + f.evil, State: "active" + f.evil,
		KeyEpoch: 2, KeyId: "k" + f.evil}}, nil
}

func (f *fakeGatekeeper) Presence(context.Context) (*apiv1.ListPresenceResponse, error) {
	return &apiv1.ListPresenceResponse{Devices: []*apiv1.DevicePresence{{DeviceId: "dev_a" + f.evil, SeenMs: 1_800_000_000_000},
		{DeviceId: "dev_b"}}, StateTimeMs: 1}, nil
}

func (f *fakeGatekeeper) ChainFile(context.Context) ([]byte, error) {
	if f.chain != nil {
		return f.chain, nil
	}
	return []byte("Q0hBSU4=\n"), nil
}

func (f *fakeGatekeeper) Send(_ context.Context, list []*signv1.GatekeeperVerdict) ([]*admin.BatchResult, error) {
	f.sent = append(f.sent, list...)
	r := &admin.BatchResult{TimeMs: 1, Node: "nod_a", Checked: "nod_b", Differences: f.diff}
	for _, v := range list {
		r.Results = append(r.Results, &apiv1.VerdictResult{DeviceId: v.GetDeviceId(), Result: "applied" + f.evil})
	}
	return []*admin.BatchResult{r}, nil
}

// TestGatekeeperCommand (plan 79 §4.13): the flags of verdict and sync make the verdicts; a difference of the check
// on another node is an error; the reads print their tables; no token is an error.
func TestGatekeeperCommand(t *testing.T) {
	f := &fakeGatekeeper{}
	old := newGatekeeper
	newGatekeeper = func(_ context.Context, text string) (gatekeeperAPI, error) {
		if text != "MGK1:test" {
			t.Errorf("the token text %q", text)
		}
		return f, nil
	}
	t.Cleanup(func() { newGatekeeper = old })
	t.Setenv(admin.EnvGatekeeperTokenFile, "")
	t.Setenv(admin.EnvGatekeeperToken, "")
	cmd := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"gatekeeper"}, args...), &out, &errb)
		return code, out.String(), errb.String()
	}
	if code, _, errs := cmd("show"); code == 0 || !strings.Contains(errs, "no gatekeeper token") {
		t.Fatalf("without a token: %d %s", code, errs)
	}
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("MGK1:test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := cmd("-token-file", tokFile, "verdict", "-device", "dev_a", "-restrict", "-reason", "no-agent",
		"-text", "The agent is missing.", "-end", "72h")
	if code != 0 || !strings.Contains(out, "dev_a") || !strings.Contains(errs, "checked on nod_b") {
		t.Fatalf("verdict: %d %s %s", code, out, errs)
	}
	v := f.sent[0]
	if v.GetState() != "restrict" || v.GetReason() != "no-agent" || v.GetText() != "The agent is missing." ||
		v.GetEndMs() < time.Now().Add(71*time.Hour).UnixMilli() {
		t.Errorf("the verdict: %v", v)
	}
	t.Setenv(admin.EnvGatekeeperToken, "MGK1:test")
	if code, _, _ := cmd("verdict", "-device", "dev_a", "-restrict", "-ok"); code != 2 {
		t.Errorf("-restrict and -ok: %d", code)
	}
	if code, _, _ := cmd("verdict", "-device", "dev_a"); code != 2 {
		t.Errorf("neither -restrict nor -ok: %d", code)
	}
	file := filepath.Join(dir, "verdicts.json")
	if err := os.WriteFile(file, []byte(`[{"device": "dev_a", "state": "ok"},
		{"device": "dev_b", "state": "restrict", "reason": "old-os", "end": "2030-01-01T00:00:00Z"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.sent = nil
	if code, _, errs := cmd("sync", "-file", file); code != 0 || len(f.sent) != 2 || f.sent[1].GetEndMs() !=
		time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli() {
		t.Fatalf("sync: %d %s %v", code, errs, f.sent)
	}
	if err := os.WriteFile(file, []byte(`[{"device": "dev_a", "state": "ok", "colour": "red"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := cmd("sync", "-file", file); code == 0 {
		t.Error("an unknown field in the file")
	}
	// A difference on the other node: an error.
	f.diff = []string{"dev_a: the other node has no verdict of this batch"}
	if code, _, errs := cmd("verdict", "-device", "dev_a", "-ok"); code == 0 || !strings.Contains(errs, "has differences") ||
		!strings.Contains(errs, "false result") {
		t.Errorf("a difference: %d %s", code, errs)
	}
	for args, want := range map[string]string{"verdicts": "The agent is missing.", "scope": "laptop",
		"show": "paused", "chain": "Q0hBSU4=", "presence": "2027-01-15T08:00:00Z"} {
		if code, out, errs := cmd(args); code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s %s", args, code, out, errs)
		}
	}
	// S-681: no text of a server node controls the terminal.
	f.evil, f.diff = "\x1b[2J\u202e", []string{"dev_a: the other node has the state \x1b[2J"}
	for _, args := range [][]string{{"verdicts"}, {"scope"}, {"show"}, {"presence"}, {"verdict", "-device", "dev_a", "-ok"}} {
		if _, out, errs := cmd(args...); strings.ContainsAny(out+errs, "\x1b\u202e") || !strings.Contains(out, `\x1b[2J`) {
			t.Errorf("%v: %q %q", args, out, errs)
		}
	}
	f.evil = ""
	if code, out, _ := cmd("scope", "-json"); code != 0 || !strings.Contains(out, `"key_epoch"`) {
		t.Errorf("scope -json: %d %s", code, out)
	}
	if code, out, _ := cmd("presence"); code != 0 || !strings.Contains(out, "dev_b") {
		t.Errorf("presence of a device that no node saw: %d %s", code, out)
	}
	if code, out, _ := cmd("presence", "-json"); code != 0 || !strings.Contains(out, `"seen_ms"`) {
		t.Errorf("presence -json: %d %s", code, out)
	}
}

// TestGatekeeperVerifyProof (plan 79 §4.11): verify-proof accepts a proof of the device for this audience with the pin
// of the token and the chain of the server nodes; it refuses another audience, another data and, with -nonce-file, the
// same nonce a second time.
func TestGatekeeperVerifyProof(t *testing.T) {
	f := &fakeGatekeeper{pin: signed.TestNetwork, chain: signedtest.Chain()}
	old := newGatekeeper
	newGatekeeper = func(context.Context, string) (gatekeeperAPI, error) { return f, nil }
	t.Cleanup(func() { newGatekeeper = old })
	t.Setenv(admin.EnvGatekeeperToken, "MGK1:test")
	dev, _, _ := sign.GenerateEd25519()
	now := time.Now()
	st, err := sign.SignMessage(sign.PurposeDeviceKey, &signv1.DeviceKeyStatement{Version: 1, NetworkId: signedtest.NetworkID,
		DeviceId: "dev_laptop", SigningPubkey: dev.Public().Key, KeyEpoch: 1, VoterId: signedtest.NodeID,
		TimeMs: now.UnixMilli(), ValidUntilMs: now.Add(time.Hour).UnixMilli()}, sign.NewEd25519Signer(signedtest.NodeKey()))
	if err != nil {
		t.Fatal(err)
	}
	data := sha256.Sum256([]byte("the key of wonko"))
	proof, err := deviceproof.Make(dev, &signv1.DeviceProofBody{Version: 1, NetworkId: signedtest.NetworkID,
		DeviceId: "dev_laptop", KeyEpoch: 1, Audience: "wonko", Data: data[:], Nonce: bytes.Repeat([]byte{7}, 16),
		TimeMs: now.UnixMilli()}, []*signv1.Signed{st})
	if err != nil {
		t.Fatal(err)
	}
	nonces := filepath.Join(t.TempDir(), "nonces")
	cmd := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"gatekeeper", "verify-proof"}, args...), &out, &errb)
		return code, out.String(), errb.String()
	}
	d := hex.EncodeToString(data[:])
	if code, out, errs := cmd("-audience", "zaphod", "-data", d, proof); code != 1 || out != "" || !strings.Contains(errs, "wrong-audience") {
		t.Errorf("another audience: %d %q %q", code, out, errs)
	}
	other := sha256.Sum256([]byte("another key"))
	if code, _, errs := cmd("-audience", "wonko", "-data", hex.EncodeToString(other[:]), proof); code != 1 ||
		!strings.Contains(errs, "wrong-data") {
		t.Errorf("another data: %d %q", code, errs)
	}
	if code, _, errs := cmd("-audience", "wonko", "-data", d, "-nonce", strings.Repeat("08", 16), proof); code != 1 ||
		!strings.Contains(errs, "wrong-nonce") {
		t.Errorf("another nonce: %d %q", code, errs)
	}
	if code, _, errs := cmd("-audience", "wonko", "-data", d, "-nonce", "", proof); code == 0 || !strings.Contains(errs, "-nonce is empty") {
		t.Errorf("an empty nonce: %d %q", code, errs)
	}
	code, out, errs := cmd("-audience", "wonko", "-data", d, "-nonce", strings.Repeat("07", 16), "-nonce-file", nonces, proof)
	if code != 0 || !strings.Contains(out, "valid: the device dev_laptop (key epoch 1") {
		t.Fatalf("a valid proof: %d %q %q", code, out, errs)
	}
	if code, _, errs := cmd("-audience", "wonko", "-data", d, "-nonce-file", nonces, proof); code != 1 || !strings.Contains(errs, "replay") {
		t.Errorf("the same nonce again: %d %q", code, errs)
	}
	// With -chain: without a server node, only with the pin of the token.
	connected := newGatekeeper
	newGatekeeper = func(context.Context, string) (gatekeeperAPI, error) {
		return nil, errors.New("no server node answered")
	}
	fp, _ := hex.DecodeString(signed.TestNetwork)
	tok, err := admin.EncodeGatekeeperToken(&apiv1.GatekeeperToken{Version: 1, NetworkId: signedtest.NetworkID,
		NetworkFingerprint: fp, GatekeeperId: "gtk_01ARZ3NDEKTSV4RRFFQ69G5FAV", Seed: make([]byte, 32),
		Targets: []*apiv1.ProposerTarget{{NodeId: signedtest.NodeID, Base: "https://203.0.113.1", Pins: [][]byte{make([]byte, 32)}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(admin.EnvGatekeeperToken, tok)
	chainFile := filepath.Join(t.TempDir(), "chain.txt")
	if err := os.WriteFile(chainFile, signedtest.Chain(), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := cmd("-audience", "wonko", "-data", d, "-chain", chainFile, proof); code != 0 ||
		!strings.Contains(out, "valid: the device dev_laptop") {
		t.Errorf("-chain without a server node: %d %q %q", code, out, errs)
	}
	if code, _, errs := cmd("-audience", "wonko", "-data", d, proof); code == 0 || !strings.Contains(errs, "no server node") {
		t.Errorf("without -chain and without a server node: %d %q", code, errs)
	}
	newGatekeeper = connected

	var out2 bytes.Buffer
	if code := run([]string{"gatekeeper", "verify-proof", "-json", "-audience", "wonko", "-data", d, proof}, &out2, io.Discard); code != 0 ||
		!strings.Contains(out2.String(), `"device_id":"dev_laptop"`) {
		t.Errorf("-json: %d %s", code, out2.String())
	}
}

// TestFileNoncesParallel (S-671): parallel calls with one nonce file accept each nonce one time and lose none.
func TestFileNoncesParallel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nonces")
	until := time.Now().Add(time.Hour)
	const n = 64
	use := func(nonce func(i int) []byte) (accepted int) {
		errs := make(chan error, n)
		for i := range n {
			go func() { errs <- (&fileNonces{path: path, now: time.Now}).Use(nonce(i), until) }()
		}
		for range n {
			switch err := <-errs; {
			case err == nil:
				accepted++
			case !errors.Is(err, deviceproof.ErrUsed):
				t.Error(err)
			}
		}
		return accepted
	}
	if got := use(func(int) []byte { return []byte("the same nonce") }); got != 1 {
		t.Errorf("the same nonce in %d parallel calls: %d accepted, want 1", n, got)
	}
	each := func(i int) []byte { return []byte{'n', byte(i)} }
	if got := use(each); got != n {
		t.Errorf("%d nonces: %d accepted", n, got)
	}
	if got := use(each); got != 0 {
		t.Errorf("the same nonces again: %d accepted, want 0", got)
	}
}

// TestGatekeeperChainOut (S-676): chain -out does not replace a chain file with a shorter chain.
func TestGatekeeperChainOut(t *testing.T) {
	long, err := signed.ChainFile(signedtest.LongerManifests())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeGatekeeper{pin: signed.TestNetwork}
	old := newGatekeeper
	newGatekeeper = func(context.Context, string) (gatekeeperAPI, error) { return f, nil }
	t.Cleanup(func() { newGatekeeper = old })
	t.Setenv(admin.EnvGatekeeperToken, "MGK1:test")
	file := filepath.Join(t.TempDir(), "chain.txt")
	for _, c := range []struct {
		name  string
		chain []byte
		ok    bool
		want  []byte
	}{{"a new file", signedtest.Chain(), true, signedtest.Chain()}, {"a longer chain", long, true, long},
		{"a shorter chain", signedtest.Chain(), false, long}} {
		f.chain = c.chain
		var out, errb bytes.Buffer
		code := run([]string{"gatekeeper", "chain", "-out", file}, &out, &errb)
		if (code == 0) != c.ok || !c.ok && !strings.Contains(errb.String(), "shorter-chain") {
			t.Errorf("%s: %d %s", c.name, code, errb.String())
		}
		if got, _ := os.ReadFile(file); !bytes.Equal(got, c.want) {
			t.Errorf("%s: the file has another chain", c.name)
		}
	}
}
