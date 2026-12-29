package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
)

// TestCaptureNoSecrets (S-660, plan 75 §9): a capture of a joined device with a renewal at the level debug has no key
// and no part of the join token: the capture file only has what a user can share.
func TestCaptureNoSecrets(t *testing.T) {
	unixOnly(t)
	old := devfeature.Features
	devfeature.Features = nil
	t.Cleanup(func() { devfeature.Features = old })
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), DeadMan: -1,
		Now: func() time.Time { return time.Now().Add(9 * time.Hour) }}) // a renewal in the step
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	if err := a.openCapture(); err != nil {
		t.Fatal(err)
	}
	l := &localService{a}
	root := withPeer(ctx, "root", unixUser(0))
	if _, err := l.StartCapture(root, connect.NewRequest(&localv1.StartCaptureRequest{})); err != nil {
		t.Fatal(err)
	}
	if err := a.Step(ctx, a.newClient(), 500*time.Millisecond); err != nil {
		t.Fatalf("step: %v", err)
	}
	a.captureTick(&captureTicker{})
	if _, err := l.StopCapture(root, connect.NewRequest(&localv1.StopCaptureRequest{})); err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(exportCapture(t, l, root)))
	if err != nil {
		t.Fatal(err)
	}
	zr.Multistream(true)
	text, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(text, []byte(`"kind":"header"`)) || !bytes.Contains(text, []byte("laptop")) {
		t.Fatalf("the capture has no header of the device: %.2000s", text)
	}

	var secrets []string
	for _, f := range []string{"signing.key", "nebula.key"} {
		raw, err := os.ReadFile(filepath.Join(dir, "keys", f))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode(raw)
		if b == nil {
			t.Fatalf("%s: no PEM", f)
		}
		body := strings.TrimSpace(string(raw[bytes.Index(raw, []byte("\n"))+1 : bytes.LastIndex(raw, []byte("-----END"))]))
		for _, line := range strings.Split(body, "\n") {
			secrets = append(secrets, f+" base64:"+line)
		}
		secrets = append(secrets, f+" hex:"+hex.EncodeToString(b.Bytes))
	}
	for _, part := range regexp.MustCompile(`[A-Za-z0-9_-]{16,}`).FindAllString(n.joinText, -1) {
		secrets = append(secrets, "join text:"+part)
	}
	for _, s := range secrets {
		name, value, _ := strings.Cut(s, ":")
		if len(value) >= 16 && bytes.Contains(text, []byte(value)) {
			t.Errorf("the capture has the secret %s (%s)", name, value)
		}
	}
}
