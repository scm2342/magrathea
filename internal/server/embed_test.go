package server

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/internal/joindesc"
)

// joinText is a join text of the node of e with the endpoints (default: the node) and the token.
func (e *env) joinText(token string, endpoints ...string) string {
	e.t.Helper()
	if len(endpoints) == 0 {
		endpoints = []string{e.url}
	}
	sd, err := joindesc.Make(joindesc.Params{NetworkName: "home", Fingerprint: e.net.Fingerprint, Endpoints: endpoints,
		Pins: [][]byte{e.net.TLSPin}, Token: token, Expires: time.Now().Add(time.Hour), IssuerNodeID: e.net.NodeID},
		e.srv.signer, e.srv.cfg.NodeCert)
	if err != nil {
		e.t.Fatal(err)
	}
	text, err := joindesc.EncodeText(sd)
	if err != nil {
		e.t.Fatal(err)
	}
	return text
}

// TestEmbedInstance (plan 73 §13 d4): the core of the library enrolls an instance with the class token of its join
// text, writes its state into the key directory, and starts again from it without a server node. A used token is
// refused. An expired certificate is renewed with the key of the instance. Leave revokes the device and deletes the
// state.
func TestEmbedInstance(t *testing.T) {
	e, laptop, class := workloadEnv(t)
	ctx := context.Background()
	e.classToken(laptop, class, "mgw_embed", "", 1)
	dir := filepath.Join(t.TempDir(), "keys")
	cfg := embed.Config{Join: e.joinText("mgw_embed"), StateDir: dir, Instance: "web", Version: "test",
		Log: slog.Default()}
	in, err := embed.Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	st := in.Status()
	if !st.Enrolled || st.Name != "web.app.home.internal" || st.Keys != embed.KeysFile || st.NotAfter.Before(time.Now()) {
		t.Errorf("the status: %+v", st)
	}
	l, err := in.Listen(443)
	if err != nil || l.Port() != 443 {
		t.Fatalf("listen: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "instance")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the state file: %v", err)
	}
	in.Stop()

	// A start from the state: the endpoints of the join text do not answer.
	cfg.Join = e.joinText("mgw_embed", "https://127.0.0.1:1")
	again, err := embed.Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Status(); got.Device != st.Device || got.Name != st.Name {
		t.Errorf("the start from the state: %+v", got)
	}
	again.Stop()

	// The token has no uses left: a second instance with a new key directory is refused.
	other := cfg
	other.Join, other.StateDir, other.Instance = e.joinText("mgw_embed"), filepath.Join(t.TempDir(), "keys"), "api"
	if _, err := embed.Start(ctx, other); err == nil || !strings.Contains(err.Error(), "no uses left") {
		t.Errorf("a used token: %v", err)
	}

	// A start from the state with an expired certificate renews it with the key of the instance.
	late := cfg
	late.Join = e.joinText("mgw_embed")
	late.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	renewed, err := embed.Start(ctx, late)
	if err != nil {
		t.Fatal(err)
	}
	if got := renewed.Status(); got.Device != st.Device || got.LastError != "" {
		t.Errorf("the renewal at the start: %+v", got)
	}
	renewed.Stop()

	// Leave: the device is revoked, and the state is deleted.
	cfg.Join = e.joinText("mgw_embed")
	last, err := embed.Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := last.Leave(ctx); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := e.state.QueryRow(`SELECT state FROM devices WHERE id = ?`, st.Device).Scan(&state); err != nil ||
		state != "revoked" {
		t.Errorf("the device after leave: %q %v", state, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "instance")); !os.IsNotExist(err) {
		t.Errorf("the state file after leave: %v", err)
	}
}
