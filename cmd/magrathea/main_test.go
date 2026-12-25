//go:build !magrathea_agent

package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/admin"
)

func TestRunUnknownCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"frobnicate"}, &out, &errOut); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), `unknown command "frobnicate"`) {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

func TestRunNoCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}

func TestRunVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if nebulaVersion != "1.12.0" {
		t.Fatalf("embedded nebula version = %q, want 1.12.0 (plans/spikes/README.md)", nebulaVersion)
	}
	if !strings.Contains(out.String(), "nebula "+nebulaVersion) {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestServerInitWithRoot(t *testing.T) {
	needServerNode(t)
	dir := t.TempDir()
	pass := filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := func(node string, more ...string) []string {
		return append([]string{"server", "init", "-dir", filepath.Join(dir, node), "-network", "home", "-owner", "alice",
			"-node-name", "n1", "-endpoint", "192.0.2.1", "-nebula-socket", filepath.Join(dir, node+".sock")}, more...)
	}
	var out, errOut bytes.Buffer
	// The root key on the node only for a lab (ADR-0044).
	if code := run(args("lab", "-root-key", filepath.Join(dir, "root.key"), "-root-passphrase-file", pass), &out, &errOut); code == 0 ||
		!strings.Contains(errOut.String(), "-root-pub") {
		t.Fatalf("-root-key without -root-on-node: %d %s", code, errOut.String())
	}
	errOut.Reset()
	if code := run(args("lab", "-root-on-node", "-root-key", filepath.Join(dir, "root.key"), "-root-passphrase-file", pass),
		&out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "MGJ1:") || !strings.Contains(out.String(), "Offline root key") ||
		!strings.Contains(errOut.String(), "WARNING") {
		t.Errorf("output:\n%s\n%s", out.String(), errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "lab", "keys", "node-cert.pb")); err != nil {
		t.Errorf("NodeCert: %v", err)
	}
	if code := run([]string{"server", "init", "-dir", filepath.Join(dir, "other"), "-network", "home", "-owner", "alice",
		"-endpoint", "x"}, &out, &errOut); code == 0 {
		t.Error("init without a root and without -no-offline-root accepted")
	}
}

// TestServerInitDetachedRoot (ADR-0044, F10): server init -root-pub writes one request for the manifest and the
// NodeCert, waits for the signature file of magrathea root sign, and makes the network with them.
func TestServerInitDetachedRoot(t *testing.T) {
	needServerNode(t)
	dir := t.TempDir()
	key, pass := filepath.Join(dir, "root.key"), filepath.Join(dir, "pass")
	if err := os.WriteFile(pass, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"root", "init", "-out", key, "-passphrase-file", pass}, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	pub := lines[len(lines)-1]
	reqDir := filepath.Join(dir, "requests")
	if err := os.Mkdir(reqDir, 0o700); err != nil {
		t.Fatal(err)
	}
	saved := stdin
	defer func() { stdin = saved }()
	stdin = &rootSigner{t: t, dir: reqDir, key: key, pass: pass}
	out.Reset()
	if code := run([]string{"server", "init", "-dir", filepath.Join(dir, "node"), "-network", "home", "-owner", "alice",
		"-node-name", "n1", "-endpoint", "192.0.2.1", "-nebula-socket", filepath.Join(dir, "node.sock"),
		"-root-pub", pub, "-root-request-dir", reqDir}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errOut.String(), out.String())
	}
	if reqs, _ := filepath.Glob(filepath.Join(reqDir, "*.mgroot")); len(reqs) != 1 {
		t.Errorf("%d requests, want one for the manifest and the NodeCert", len(reqs))
	}
	if _, err := os.Stat(filepath.Join(dir, "node", "keys", "node-cert.pb")); err != nil {
		t.Errorf("NodeCert: %v", err)
	}
	if !strings.Contains(out.String(), "MGJ1:") || strings.Contains(out.String(), "Offline root key:") {
		t.Errorf("output:\n%s", out.String())
	}
}

// rootSigner is the admin at the machine with the root: when the command asks for the signature file, it signs the
// newest request with magrathea root sign and gives the path.
type rootSigner struct {
	t              *testing.T
	dir, key, pass string
	buf            []byte
}

func (r *rootSigner) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		reqs, _ := filepath.Glob(filepath.Join(r.dir, "*.mgroot"))
		if len(reqs) == 0 {
			r.t.Fatal("no request")
		}
		req := reqs[len(reqs)-1]
		var out, errOut bytes.Buffer
		if code := run([]string{"root", "sign", "-yes", "-root-key", r.key, "-root-passphrase-file", r.pass, req}, &out, &errOut); code != 0 {
			r.t.Fatalf("root sign: %s", errOut.String())
		}
		r.buf = []byte(req + ".sig\n")
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// TestServerEndpointHost (found by the VM test pkg-server, 2026-12-05): -endpoint is a host name or an address; a port
// or a URL made a network that no device could join ("https://[192.0.2.1:4242]:4242/…"). init and prepare-join refuse
// it.
func TestServerEndpointHost(t *testing.T) {
	needServerNode(t) // S-391: Windows stops the commands of a node first
	for _, e := range []string{"192.0.2.1:4242", "vpn.example.com:4242", "https://vpn.example.com", "[2001:db8::1]"} {
		for _, args := range [][]string{
			{"server", "init", "-dir", t.TempDir(), "-network", "home", "-owner", "alice", "-no-offline-root",
				"-endpoint", e},
			{"server", "prepare-join", "-dir", t.TempDir(), "-name", "n2", "-endpoint", e},
			// S-154 (SR-2026-12-05b): also the restore.
			{"server", "recover", "-dir", t.TempDir(), "-from-backup", "/nonexistent", "-identity", "/nonexistent",
				"-endpoint", e},
		} {
			var out, errb bytes.Buffer
			if code := run(args, &out, &errb); code == 0 || !strings.Contains(errb.String(), "-endpoint") {
				t.Errorf("%v: exit %d, %s", args[:2], code, errb.String())
			}
		}
	}
}

// TestConfirmAnswers: a question with [y/N] accepts y and yes in any case; the review of a change set without a
// terminal and without -yes is refused (release 0.41, question 431): nothing changes, and the error names -yes.
func TestConfirmAnswers(t *testing.T) {
	for in, want := range map[string]bool{"y\n": true, "Y": true, "yes\n": true, " YES ": true, "n": false, "": false,
		"yess": false, "ja": false} {
		if isYes(in) != want {
			t.Errorf("isYes(%q) = %v", in, !want)
		}
	}
	saved := stdin
	defer func() { stdin = saved }()
	stdin = strings.NewReader("")
	var out, errb bytes.Buffer
	err := reviewer(&out, &errb, false, true)(nil)
	if err == nil || !strings.Contains(err.Error(), "no terminal: nothing changed; -yes applies without a question") {
		t.Fatalf("no terminal, no -yes: %v", err)
	}
	errb.Reset()
	if err := reviewer(&out, &errb, true, true)(nil); err != nil || errb.Len() != 0 {
		t.Errorf("-yes: %v %q", err, errb.String())
	}
}

// TestProposedExitCode (release 0.41, question 431): a command whose change set waits for approvals ends with the
// exit code 3, after its output (a secret that the command shows only once still comes).
func TestProposedExitCode(t *testing.T) {
	var out bytes.Buffer
	if err := appliedTo(&out)(0, &admin.ProposedError{ID: "chg_1"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Proposed: change set chg_1") || takeResult(&out) != codeWaits {
		t.Fatalf("proposed: %q", out.String())
	}
	if takeResult(&out) != codeOK {
		t.Error("the mark stays after it was taken")
	}
	// Plan 67 B24 (question 577): a proposal that only break-glass applies (a guard) is refused: the exit code 4.
	var guard bytes.Buffer
	if err := appliedTo(&guard)(0, &admin.ProposedError{ID: "chg_5", Guard: "the type dns is managed by a file"}); err != nil ||
		takeResult(&guard) != codeRefused {
		t.Errorf("guard: %v %q", err, guard.String())
	}
	// S-252 (SR-2026-12-10): a proposal that waits for the passkey of its author, and a proposal of admin unmanaged.
	var pk bytes.Buffer
	if err := appliedTo(&pk)(0, &admin.PasskeyProposedError{ID: "chg_3", Policy: "webauthn"}); err != nil ||
		!strings.Contains(pk.String(), "chg_3") || takeResult(&pk) != codeWaits {
		t.Errorf("passkey: %v %q", err, pk.String())
	}
	var um bytes.Buffer
	if done, err := proposedOrErr(&admin.ProposedError{ID: "chg_4"}, "simon", "", "", &um); !done || err != nil ||
		takeResult(&um) != codeWaits {
		t.Errorf("unmanaged: %v %v %q", done, err, um.String())
	}
	var applied bytes.Buffer
	if err := appliedTo(&applied)(7, nil); err != nil || takeResult(&applied) != codeOK {
		t.Errorf("applied: %v", err)
	}
	st := &clientCtx{}
	l := clientLeaf("x", "magrathea test", "", st, func(_ *flag.FlagSet, _ *clientCtx, x cmdIO) func() error {
		return func() error {
			_ = appliedTo(x.stdout)(0, &admin.ProposedError{ID: "chg_2"})
			fmt.Fprintln(x.stdout, "the secret")
			return nil
		}
	})
	var o, e bytes.Buffer
	if code := l.exec("magrathea", []string{"x"}, cmdIO{stdout: &o, stderr: &e}); code != codeWaits ||
		!strings.Contains(o.String(), "the secret") {
		t.Errorf("exit code %d, output %q %q", code, o.String(), e.String())
	}
}

// TestBackupKeyAttestReview (S-253, SR-2026-12-10): consent backup-key attest has the review and the question of the
// other admin commands: without a terminal and without -yes it is refused.
func TestBackupKeyAttestReview(t *testing.T) {
	c := &admin.Client{}
	var out, errb bytes.Buffer
	if code := consentBackupKey(c, cmdIO{stdout: &out, stderr: &errb}, []string{"attest"}, false); code != 2 {
		t.Fatalf("usage: %d", code)
	}
	if c.Confirm == nil {
		t.Fatal("no review")
	}
	if err := c.Confirm(nil); err == nil || !strings.Contains(err.Error(), "-yes") {
		t.Errorf("no terminal, no -yes: %v", err)
	}
}
