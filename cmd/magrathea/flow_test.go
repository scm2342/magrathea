package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/servernode"
)

func TestMain(m *testing.M) {
	// The overlay addresses do not exist in these tests: fail fast to the underlay endpoint.
	apiclient.DialTimeout = 200 * time.Millisecond
	os.Exit(m.Run())
}

// cli runs the binary in this process and returns stdout; it fails the test on a non-zero exit code.
func cli(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 {
		t.Fatalf("magrathea %s: exit %d\n%s%s", strings.Join(args, " "), code, out.String(), errOut.String())
	}
	return out.String()
}

func cliFails(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code == 0 {
		t.Fatalf("magrathea %s: success, want a failure\n%s", strings.Join(args, " "), out.String())
	}
	return errOut.String()
}

// TestCLIFlow: init, run, join, profile, token, second join, approve, policy, revoke.
func TestCLIFlow(t *testing.T) {
	base := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	srvDir := filepath.Join(base, "server")
	cli(t, "server", "init", "-dir", srvDir, "-network", "home", "-owner", "alice", "-node-name", "n1",
		"-endpoint", "127.0.0.1", "-api-port", strconv.Itoa(port), "-no-offline-root", "-cidr4", "10.87.0.0/16",
		"-nebula-socket", filepath.Join(base, "srv.sock"))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	leader := make(chan struct{})
	go func() {
		done <- servernode.RunWith(ctx, srvDir, servernode.RunOptions{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			OnLeader: func() { close(leader) }})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("server: %v", err)
		}
	}()
	// The node accepts changes only after its election (some seconds on a slow disk).
	select {
	case <-leader:
	case <-time.After(60 * time.Second):
		t.Fatal("the server node did not become the leader")
	}

	laptop, db := filepath.Join(base, "laptop"), filepath.Join(base, "db")
	agentFlags := func(dir string) []string {
		return []string{"-dir", dir, "-nebula-socket", filepath.Join(dir, "neb.sock")}
	}
	out := cli(t, append(append([]string{"join"}, agentFlags(laptop)...), "-yes", "-name", "laptop",
		filepath.Join(srvDir, "owner.mgjoin"))...)
	if !strings.Contains(out, "State: active") || !strings.Contains(out, "Offline root: none") {
		t.Errorf("join output:\n%s", out)
	}
	adm := func(args ...string) string { return cli(t, append([]string{"admin", "-dir", laptop}, args...)...) }

	// Credentials and login (step 8a): administration needs a session.
	t.Setenv("MAGRATHEA_SESSION_FILE", filepath.Join(base, "session.pb"))
	if errOut := cliFails(t, "admin", "-dir", laptop, "device", "list"); !strings.Contains(errOut, "login necessary") {
		t.Errorf("admin without login: %s", errOut)
	}
	passFile, secretFile := filepath.Join(base, "pass"), filepath.Join(base, "totp")
	if err := os.WriteFile(passFile, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin = totpInput(t, secretFile, 0)
	out = cli(t, "credential", "-dir", laptop, "-password-file", passFile, "-totp-secret-out", secretFile, "setup")
	// The account in the authenticator app: the issuer Magrathea, <login>@<network>.
	if !strings.Contains(out, "otpauth://totp/Magrathea:alice@home?") || !strings.Contains(out, "issuer=Magrathea") ||
		strings.Count(out, "-") < 30 {
		t.Errorf("credential setup:\n%s", out)
	}
	stdin = totpInput(t, secretFile, 0)
	cli(t, "login", "-dir", laptop, "-password-file", passFile)
	if who := cli(t, "whoami", "-dir", laptop); !strings.Contains(who, "User: alice") || !strings.Contains(who, "Session: ses_") {
		t.Errorf("whoami:\n%s", who)
	}
	adm("profile", "put", "-name", "server", "-mode", "holding", "-outage-budget", "72h")
	tokFile := filepath.Join(base, "db.mgjoin")
	out = adm("token", "create", "-profile", "server", "-mode", "holding", "-uses", "0", "-out", tokFile)
	if !strings.Contains(out, "MGJ1:") {
		t.Errorf("token output:\n%s", out)
	}
	out = cli(t, append(append([]string{"join"}, agentFlags(db)...), "-yes", "-name", "db", tokFile)...)
	if !strings.Contains(out, "State: quarantined") {
		t.Errorf("second join:\n%s", out)
	}
	// A quarantined device can not call the admin service (ADR-0027 item 4).
	if errOut := cliFails(t, "admin", "-dir", db, "token", "create", "-profile", "server"); !strings.Contains(errOut, "permission_denied") {
		t.Errorf("admin from a quarantined device: %s", errOut)
	}
	adm("device", "approve", "db")
	// The session of the laptop (the same session file) does not work for another device (plans/13).
	if errOut := cliFails(t, "admin", "-dir", db, "token", "create", "-profile", "server"); !strings.Contains(errOut, "unauthenticated") {
		t.Errorf("session of another device: %s", errOut)
	}
	policy := filepath.Join(base, "policy.mgpolicy")
	if err := os.WriteFile(policy, []byte("allow from user:alice to device:db icmp, tcp/22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The review of plans/19: risk class, reachability diff and the changed hosts, before the change set.
	if out := adm("policy", "set", policy); !strings.Contains(out, "Review: risk medium") ||
		!strings.Contains(out, "gets icmp on 1 host") || !strings.Contains(out, "New configuration:") || !strings.Contains(out, "db") {
		t.Errorf("review of the policy change:\n%s", out)
	}
	if out := adm("policy", "show"); !strings.Contains(out, "device:db") {
		t.Errorf("policy show:\n%s", out)
	}
	// Revisions (step 8c): list with the hash chain, show, and rollback of the policy change.
	chg := func(args ...string) string { return cli(t, append([]string{"change", "-dir", laptop}, args...)...) }
	top := func() string { return strings.Fields(chg("list"))[0] }
	policyRev := top()
	if show := chg("show", policyRev); !strings.Contains(show, "setPolicy") || !strings.Contains(show, "Undo") {
		t.Errorf("change show:\n%s", show)
	}
	chg("rollback", policyRev)
	if out := adm("policy", "show"); strings.Contains(out, "device:db") {
		t.Errorf("policy after the rollback:\n%s", out)
	}
	adm("policy", "set", policy)
	if err := os.WriteFile(policy, []byte("allow from group:nope to any icmp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if errOut := cliFails(t, "admin", "-dir", laptop, "policy", "set", policy); !strings.Contains(errOut, "group:nope does not exist") {
		t.Errorf("bad policy: %s", errOut)
	}
	list := adm("device", "list")
	if !strings.Contains(list, "db") || !strings.Contains(list, "active") {
		t.Errorf("device list:\n%s", list)
	}
	adm("device", "revoke", "db")
	if errOut := cliFails(t, "change", "-dir", laptop, "rollback", top()); !strings.Contains(errOut, "can not be reverted") {
		t.Errorf("rollback of a revocation: %s", errOut)
	}
	if list := adm("device", "list"); !strings.Contains(list, "revoked") {
		t.Errorf("device list after revoke:\n%s", list)
	}
	if errOut := cliFails(t, "admin", "-dir", laptop, "device", "revoke", "db"); !strings.Contains(errOut, `no device "db"`) {
		t.Errorf("second revoke: %s", errOut)
	}
	// Users and roles (plan 19, step 0.2a).
	if out := adm("user", "create", "-login", "bob", "-name", "Bob", "-roles", "admin"); !strings.Contains(out, "token create -user bob") {
		t.Errorf("user create:\n%s", out)
	}
	userLine := func(login string) string {
		for _, l := range strings.Split(adm("user", "list"), "\n") {
			if f := strings.Fields(l); len(f) > 0 && f[0] == login {
				return l
			}
		}
		return ""
	}
	if l := userLine("bob"); !strings.Contains(l, " admin ") || !strings.Contains(l, "Bob") {
		t.Errorf("user list, bob: %q", l)
	}
	adm("user", "roles", "bob", "viewer", "approver")
	if l := userLine("bob"); !strings.Contains(l, "approver,viewer") {
		t.Errorf("roles of bob: %q", l)
	}
	adm("user", "disable", "bob")
	if l := userLine("bob"); !strings.Contains(l, "disabled") {
		t.Errorf("bob not disabled: %q", l)
	}
	adm("user", "enable", "bob")
	if l := userLine("alice"); !strings.Contains(l, "owner") {
		t.Errorf("user list, alice: %q", l)
	}
	// Admin records of the overlay zone (plan 21, step 0.4b).
	adm("dns", "record", "add", "-name", "gitlab", "-type", "a", "-value", "10.87.0.30")
	adm("dns", "record", "add", "-name", "docs", "-type", "CNAME", "-value", "gitlab.home.internal", "-ttl", "60")
	adm("dns", "record", "add", "-name", "laptop.alice", "-type", "A", "-value", "10.87.0.31")
	out = adm("dns", "record", "list")
	for _, want := range []string{"Zone home.internal", "gitlab", "10.87.0.30", "docs", "CNAME", "gitlab.home.internal",
		"(hides the automatic name laptop.alice.home.internal)"} {
		if !strings.Contains(out, want) {
			t.Errorf("dns record list without %q:\n%s", want, out)
		}
	}
	if errOut := cliFails(t, "admin", "-dir", laptop, "dns", "record", "add", "-name", "gitlab", "-type", "CNAME",
		"-value", "example.org"); !strings.Contains(errOut, "a CNAME can not be together") {
		t.Errorf("CNAME next to A: %s", errOut)
	}
	adm("dns", "record", "remove", "gitlab")
	adm("dns", "record", "remove", "laptop.alice", "-type", "A")
	if out := adm("dns", "record", "list"); strings.Contains(out, "10.87.0.30") || strings.Contains(out, "hides") {
		t.Errorf("dns record list after remove:\n%s", out)
	}
	if errOut := cliFails(t, "admin", "-dir", laptop, "dns", "record", "remove", "gitlab"); !strings.Contains(errOut, "no DNS record gitlab") {
		t.Errorf("second remove: %s", errOut)
	}
	cli(t, "logout", "-dir", laptop)
	if errOut := cliFails(t, "admin", "-dir", laptop, "device", "list"); !strings.Contains(errOut, "login necessary") {
		t.Errorf("admin after logout: %s", errOut)
	}
}

// totpInput is stdin with one line: the TOTP code of the secret in file (read when the code is asked), for the
// step now + offset.
func totpInput(t *testing.T, file string, offset int) io.Reader {
	return &lazyLine{f: func() string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("TOTP secret: %v", err)
		}
		seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		return credential.TOTPCode(seed, uint64(int(credential.TOTPStep(time.Now()))+offset)) + "\n"
	}}
}

type lazyLine struct {
	f    func() string
	data *strings.Reader
}

func (l *lazyLine) Read(p []byte) (int, error) {
	if l.data == nil {
		l.data = strings.NewReader(l.f())
	}
	return l.data.Read(p)
}
