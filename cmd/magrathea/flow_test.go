//go:build !magrathea_agent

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
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/testplatform"
	"github.com/slackhq/nebula/cert"
	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/curve25519"
)

func TestMain(m *testing.M) {
	// The overlay addresses do not exist in these tests: fail fast to the underlay endpoint.
	apiclient.DialTimeout = 200 * time.Millisecond
	// No test uses the agent of the host that runs it (the systemd agent, or magrathea up of the user): the
	// result must not depend on the host, and a test must not change a real agent.
	tmp, err := os.MkdirTemp("", "magrathea-cmd-test")
	if err != nil {
		panic(err)
	}
	clientSocket, clientAgentDir = filepath.Join(tmp, "no-agent.sock"), filepath.Join(tmp, "no-agent")
	os.Setenv("HOME", filepath.Join(tmp, "home"))
	code := m.Run()
	os.RemoveAll(tmp)
	os.Exit(code)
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
	needServerNode(t)
	base := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	srvDir := filepath.Join(base, "server")
	// S-535: with -json, the join text of the owner is only in the JSON object, not on stderr.
	cliJSONSecret(t, func(e jsonEnvelope) []string { return []string{lineAfter(e.Output, "Join the first device")} },
		"server", "init", "-dir", srvDir, "-network", "home", "-owner", "alice", "-node-name", "n1",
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
	case <-time.After(3 * time.Minute): // E-05: an election under the load of check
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
	adm := func(args ...string) string {
		return cli(t, append([]string{"admin", "-yes", "-dir", laptop}, args...)...)
	}

	// Credentials and login (step 8a): administration needs a session.
	t.Setenv("MAGRATHEA_SESSION_FILE", filepath.Join(base, "session.pb"))
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "list"); !strings.Contains(errOut, "login necessary") {
		t.Errorf("admin without login: %s", errOut)
	}
	passFile, secretFile := filepath.Join(base, "pass"), filepath.Join(base, "totp")
	if err := os.WriteFile(passFile, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin = totpInput(t, secretFile, 0)
	// S-535: with -json, the TOTP secret and the recovery codes are only in the JSON object, not on stderr.
	e := cliJSONSecret(t, func(e jsonEnvelope) []string {
		b, _ := os.ReadFile(secretFile)
		secrets := []string{strings.TrimSpace(string(b))}
		for i, l := range e.Output {
			if strings.HasPrefix(l, "Recovery codes") {
				for _, c := range e.Output[i+1:] {
					secrets = append(secrets, strings.TrimSpace(c))
				}
			}
		}
		if len(secrets) < 5 {
			t.Errorf("credential setup -json: no recovery codes: %q", e.Output)
		}
		return secrets
	}, "credential", "-dir", laptop, "-password-file", passFile, "-totp-secret-out", secretFile, "setup")
	out = strings.Join(e.Output, "\n")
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
	// Plan 67 B22, CLI-04: the CLI lists the profiles.
	if out := adm("profile", "list"); !regexp.MustCompile(`(?m)^PROFILE +MODE +GROUPS +OUTAGE-BUDGET .*\n` +
		`server +holding +- +3d +90d +365d +inherit +inherit +0 +-$`).MatchString(out) {
		t.Errorf("profile list:\n%s", out)
	}
	tokFile := filepath.Join(base, "db.mgjoin")
	// S-535: with -json, the join text of a token is only in the JSON object.
	cliJSONSecret(t, func(e jsonEnvelope) []string {
		for _, l := range e.Output {
			if strings.HasPrefix(l, "MGJ1:") {
				return []string{l}
			}
		}
		return nil
	}, "admin", "-yes", "-dir", laptop, "token", "create", "-profile", "server", "-uses", "1")
	out = adm("token", "create", "-profile", "server", "-mode", "holding", "-uses", "0", "-out", tokFile)
	if !strings.Contains(out, "MGJ1:") {
		t.Errorf("token output:\n%s", out)
	}
	out = cli(t, append(append([]string{"join"}, agentFlags(db)...), "-yes", "-name", "db", tokFile)...)
	if !strings.Contains(out, "State: quarantined") {
		t.Errorf("second join:\n%s", out)
	}
	// A quarantined device can not call the admin service (ADR-0027 item 4).
	if errOut := cliFails(t, "admin", "-yes", "-dir", db, "token", "create", "-profile", "server"); !strings.Contains(errOut, "permission_denied") {
		t.Errorf("admin from a quarantined device: %s", errOut)
	}
	// Plan 67 B10 (question 579): reject is only for a waiting device; an approved device is revoked.
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "reject", "laptop"); !strings.Contains(errOut,
		"laptop is active: reject only a waiting device (pending or quarantined); an approved device: device revoke") {
		t.Errorf("reject of an active device: %s", errOut)
	}
	adm("device", "approve", "db")
	// Plan 67 B22, CLI-05: a header, and the filters of MCP list_devices.
	if out := adm("device", "list", "-owner", "profile:server"); !regexp.MustCompile(
		`^NAME +STATE +ADDRESS +CODE +OWNER +GROUPS +NOTES\ndb +active +\S+ +\S+ +profile:\S+ +mg:member +`).MatchString(out) ||
		strings.Contains(out, "laptop") {
		t.Errorf("device list -owner profile:server:\n%s", out)
	}
	if out := adm("device", "list", "-name", "lap", "-state", "active"); !strings.Contains(out, "\nlaptop ") ||
		strings.Contains(out, "\ndb ") {
		t.Errorf("device list -name lap:\n%s", out)
	}
	// Question 587: -json gives the data of a list and the result of a change.
	if e := decodeEnvelope(t, adm("device", "list", "-name", "db", "-json")); e.Command != "admin device list" ||
		!strings.Contains(string(e.Result["devices"]), `"name":"db"`) || strings.Contains(string(e.Result["devices"]), "laptop") {
		t.Errorf("device list -json: %+v", e)
	}
	if e := decodeEnvelope(t, adm("group", "create", "ops", "-json")); !strings.Contains(string(e.Result["change"]),
		`"state":"applied"`) {
		t.Errorf("group create -json: %+v", e)
	}
	if e := decodeEnvelope(t, cli(t, "status", "-dir", laptop, "-json")); string(e.Result["joined"]) != "true" ||
		!strings.Contains(string(e.Result["device"]), `"name":"laptop"`) {
		t.Errorf("status -json: %+v", e)
	}
	if out := adm("profile", "list"); !regexp.MustCompile(`(?m)^server .* 1 +-$`).MatchString(out) {
		t.Errorf("profile list: the device of the profile:\n%s", out)
	}
	if out := adm("device", "list", "-group", "nope"); strings.Count(out, "\n") != 1 {
		t.Errorf("device list -group nope:\n%s", out)
	}
	// The session of the laptop (the same session file) does not work for another device (plans/13).
	if errOut := cliFails(t, "admin", "-yes", "-dir", db, "token", "create", "-profile", "server"); !strings.Contains(errOut, "unauthenticated") {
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
	chg := func(args ...string) string {
		return cli(t, append([]string{"change", "-yes", "-dir", laptop}, args...)...)
	}
	top := func() string { return strings.Fields(strings.Split(chg("list"), "\n")[1])[0] } // after the header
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
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "policy", "set", policy); !strings.Contains(errOut, "group:nope does not exist") {
		t.Errorf("bad policy: %s", errOut)
	}
	list := adm("device", "list")
	if !strings.Contains(list, "db") || !strings.Contains(list, "active") {
		t.Errorf("device list:\n%s", list)
	}
	// The server node is a host of the list (plan 26), the last row; device commands do not find it. Its
	// certificate comes into the state with the replication of the issue log of the node (2 s after the issue; after
	// a failed try, the next one is a minute later: the check failed once without the wait).
	for deadline := time.Now().Add(90 * time.Second); !strings.Contains(list, "(server node, certificate until") &&
		time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		list = adm("device", "list")
	}
	if lines := strings.Split(strings.TrimSpace(list), "\n"); !strings.HasPrefix(lines[len(lines)-1], "n1 ") ||
		!strings.Contains(lines[len(lines)-1], "(server node, certificate until") {
		t.Errorf("device list without the server node:\n%s", list)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "suspend", "n1"); !strings.Contains(errOut, `no device "n1"`) {
		t.Errorf("suspend of a server node: %s", errOut)
	}
	adm("node", "strict-outbound", "n1", "on")
	if out := adm("node", "list"); !strings.Contains(out, "strict outbound") {
		t.Errorf("node list after strict-outbound on:\n%s", out)
	}
	adm("node", "strict-outbound", "n1", "off")
	if out := adm("node", "list"); strings.Contains(out, "strict outbound") {
		t.Errorf("node list after strict-outbound off:\n%s", out)
	}
	// The features (question 174): the node gate has the operations of 0.16; the settings of the device features.
	// Release 0.19: the enabled features by name (the ratchet), none waits, and the versions.
	if out := adm("feature", "list"); !strings.Contains(out, "enabled  cmd/39/1") || strings.Contains(out, "waits") ||
		!strings.Contains(out, "Versions: server nodes: ") || !strings.Contains(out, "quota 90 %") ||
		!strings.Contains(out, "grace period 240h0m0s") {
		t.Errorf("features:\n%s", out)
	}
	adm("feature", "setting", "-quota", "80", "-grace", "48h")
	if out := adm("feature", "list"); !strings.Contains(out, "quota 80 %") || !strings.Contains(out, "grace period 48h0m0s") {
		t.Errorf("features after the settings:\n%s", out)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "feature", "hold", "device/none", "on"); !strings.Contains(errOut,
		"not a device feature") {
		t.Errorf("hold of an unknown feature: %s", errOut)
	}
	// The lifecycle of new devices (release 0.17): the settings; a token in the mode auto-restricted.
	if out := adm("device", "setting"); !strings.Contains(out, "auto-restricted: 168h0m0s; pending expiry: 720h0m0s; restricted for users: off") {
		t.Errorf("device setting:\n%s", out)
	}
	adm("device", "setting", "-restricted", "3d", "-restricted-for-users", "on")
	if out := adm("device", "setting"); !strings.Contains(out, "auto-restricted: 72h0m0s; pending expiry: 720h0m0s; restricted for users: on") {
		t.Errorf("device setting after the change:\n%s", out)
	}
	adm("token", "create", "-user", "alice", "-mode", "auto-restricted")
	// A relay (ADR-0051).
	adm("node", "relay", "n1", "on")
	if out := adm("node", "list"); !strings.Contains(out, "  relay") {
		t.Errorf("node list after relay on:\n%s", out)
	}
	adm("node", "relay", "n1", "off")
	if out := adm("node", "list"); strings.Contains(out, "relay") {
		t.Errorf("node list after relay off:\n%s", out)
	}
	// New endpoints (plan 31, question 172): critical; node list shows the API endpoints of the manifest.
	// The change applies when the voter signed the manifest; under load the CLI can return before (it then says that
	// the manifest waits for the signatures), thus the test waits for the new manifest as an admin does.
	adm("node", "endpoints", "-endpoint", "127.0.0.1,localhost", "-overlap", "1h", "n1")
	var nodes string
	for deadline := time.Now().Add(3 * time.Minute); ; time.Sleep(time.Second) {
		if nodes = adm("node", "list"); strings.Contains(nodes, "https://localhost:") || time.Now().After(deadline) {
			break
		}
	}
	if !strings.Contains(nodes, "https://localhost:") {
		t.Errorf("node list after node endpoints:\n%s", nodes)
	}
	// Rename (plan 26): a name of a server node is not free.
	adm("device", "rename", "db", "db-1")
	adm("device", "rename", "db-1", "db")
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "rename", "db", "n1"); !strings.Contains(errOut, "in use by a server node") {
		t.Errorf("rename to the node name: %s", errOut)
	}
	dbAddr := regexp.MustCompile(`(?m)^db\s.*?(10\.87\.[0-9.]+)`).FindStringSubmatch(adm("device", "list"))
	if dbAddr == nil {
		t.Fatalf("no address of db:\n%s", adm("device", "list"))
	}
	adm("device", "revoke", "db")
	if errOut := cliFails(t, "change", "-yes", "-dir", laptop, "rollback", top()); !strings.Contains(errOut, "can not be reverted") {
		t.Errorf("rollback of a revocation: %s", errOut)
	}
	// Release 0.27: the list hides the revoked devices by default; -state revoked shows them.
	if list := adm("device", "list"); strings.Contains(list, "revoked") {
		t.Errorf("device list after revoke shows the revoked device:\n%s", list)
	}
	if list := adm("device", "list", "-state", "revoked"); !regexp.MustCompile(`(?m)^db\s.*revoked`).MatchString(list) {
		t.Errorf("device list -state revoked:\n%s", list)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "list", "-state", "gone"); !strings.Contains(errOut, `unknown state "gone"`) {
		t.Errorf("device list -state gone: %s", errOut)
	}
	// Release 0.28 (plan 35): the network defaults of the limits and the limits of a user.
	if out := adm("device", "idle-defaults"); !strings.Contains(out, "user devices: idle 30 days, confirmation 180 days; "+
		"service devices: idle off, confirmation off") {
		t.Errorf("device idle-defaults:\n%s", out)
	}
	if out := adm("user", "idle", "alice"); !strings.Contains(out, "user alice: idle inherit, confirmation inherit") {
		t.Errorf("user idle:\n%s", out)
	}
	// Plan 70 §10a: the device limit: the default, the own value of a user, the list.
	if out := adm("device", "limit"); !strings.Contains(out, "(devices.max_per_user): 20") {
		t.Errorf("device limit:\n%s", out)
	}
	if out := adm("user", "device-limit", "alice", "40"); !strings.Contains(out, "Applied") {
		t.Errorf("user device-limit alice 40:\n%s", out)
	}
	if out := adm("user", "device-limit", "alice"); !strings.Contains(out, "user alice: device limit 40; devices: ") ||
		!strings.Contains(out, " of 40") {
		t.Errorf("user device-limit alice:\n%s", out)
	}
	if out := adm("user", "list"); !strings.Contains(out, "DEVICES") || !strings.Contains(out, " of 40") {
		t.Errorf("user list:\n%s", out)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "limit", "inherit"); !strings.Contains(errOut, "only for a user") {
		t.Errorf("device limit inherit: %s", errOut)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "user", "idle", "alice", "-idle", "1d"); !strings.Contains(errOut, "minimum") {
		t.Errorf("user idle -idle 1d (the flag after the name): %s", errOut)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "idle-defaults", "-user-devices", "inherit"); !strings.Contains(errOut, "inherit: only") &&
		!strings.Contains(errOut, "a duration") {
		t.Errorf("idle-defaults inherit: %s", errOut)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "revoke", "db"); !strings.Contains(errOut, `no device "db"`) {
		t.Errorf("second revoke: %s", errOut)
	}
	// A replacement (plan 31, question 168): the new device gets the name and the address of the revoked db.
	replFile := filepath.Join(base, "db2.mgjoin")
	adm("token", "create", "-replace", "db", "-mode", "auto", "-out", replFile)
	db2 := filepath.Join(base, "db2")
	cli(t, append(append([]string{"join"}, agentFlags(db2)...), "-yes", "-name", "other", replFile)...)
	if list := adm("device", "list"); !regexp.MustCompile(`(?m)^db\s.*active.*`+regexp.QuoteMeta(dbAddr[1])+`\b`).MatchString(list) &&
		!regexp.MustCompile(`(?m)^db\s.*`+regexp.QuoteMeta(dbAddr[1])+`\b.*active`).MatchString(list) {
		t.Errorf("no active db with %s after the replacement:\n%s", dbAddr[1], list)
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
	// Groups of users (plan 26): the devices of the user get the group; the device members stay.
	adm("group", "create", "admins")
	adm("device", "groups", "laptop", "admins")
	adm("group", "members", "admins", "alice", "bob")
	groupLine := func() string {
		for _, l := range strings.Split(adm("group", "list"), "\n") {
			if strings.HasPrefix(l, "admins ") {
				return l
			}
		}
		return ""
	}
	if l := groupLine(); !strings.Contains(l, "alice,bob") || !strings.Contains(l, "laptop") {
		t.Errorf("group list: %q", l)
	}
	adm("group", "members", "admins")
	if l := groupLine(); strings.Contains(l, "alice") || !strings.Contains(l, "laptop") {
		t.Errorf("group list without users: %q", l)
	}
	// Plan 68 §4.1: the limits of the group layer (a group without users: only a warning of the review).
	if out := adm("group", "idle", "admins", "-confirm", "8h"); !strings.Contains(out, "Applied") {
		t.Errorf("group idle -confirm 8h:\n%s", out)
	}
	if l := groupLine(); !strings.Contains(l, "confirmation 8 h") {
		t.Errorf("group list with the limits: %q", l)
	}
	if out := adm("group", "idle", "admins"); !strings.Contains(out, "group admins: idle inherit, confirmation 8 h") {
		t.Errorf("group idle:\n%s", out)
	}
	if out := adm("user", "idle", "alice"); !strings.Contains(out, "effective: idle 30 days (network), confirmation "+
		"180 days (network)") {
		t.Errorf("user idle, the effective limits:\n%s", out)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "group", "members", "nope", "alice"); !strings.Contains(errOut, `no group "nope"`) {
		t.Errorf("members of a missing group: %s", errOut)
	}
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
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "dns", "record", "add", "-name", "gitlab", "-type", "CNAME",
		"-value", "example.org"); !strings.Contains(errOut, "a CNAME can not be together") {
		t.Errorf("CNAME next to A: %s", errOut)
	}
	adm("dns", "record", "remove", "gitlab")
	adm("dns", "record", "remove", "laptop.alice", "-type", "A")
	if out := adm("dns", "record", "list"); strings.Contains(out, "10.87.0.30") || strings.Contains(out, "hides") {
		t.Errorf("dns record list after remove:\n%s", out)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "dns", "record", "remove", "gitlab"); !strings.Contains(errOut, "no DNS record gitlab") {
		t.Errorf("second remove: %s", errOut)
	}
	unmanagedFlow(t, base, adm)
	cli(t, "logout", "-dir", laptop)
	if errOut := cliFails(t, "admin", "-yes", "-dir", laptop, "device", "list"); !strings.Contains(errOut, "login necessary") {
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

// unmanagedFlow (plans/25): the gate, both ways (the public key of the device; the key of the CLI), the files, the
// mark in the device list, and the renewal.
func unmanagedFlow(t *testing.T, base string, adm func(...string) string) {
	t.Helper()
	pub, _, err := pki.NewNebulaKey()
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(base, "device.pub")
	if err := os.WriteFile(pubFile, cert.MarshalPublicKeyToPEM(cert.Curve_CURVE25519, pub), 0o600); err != nil {
		t.Fatal(err)
	}
	if errOut := cliFails(t, "admin", "-yes", "-dir", filepath.Join(base, "laptop"), "unmanaged", "create", "-name", "simon",
		"-user", "alice", "-pubkey", pubFile); !strings.Contains(errOut, "off in this network") {
		t.Errorf("add without the gate: %s", errOut)
	}
	adm("unmanaged", "gate", "90d")
	way1 := filepath.Join(base, "simon")
	out := adm("unmanaged", "create", "-name", "simon", "-user", "alice", "-pubkey", pubFile, "-lifetime", "30d", "-out", way1)
	for _, want := range []string{"Unmanaged device simon", "BEGIN NEBULA CERTIFICATE", "Lighthouses", "→ 127.0.0.1:",
		"firewall:", "ca.crt", "nebula.yml"} {
		if !strings.Contains(out, want) {
			t.Errorf("add (way 1) without %q:\n%s", want, out)
		}
	}
	checkUnmanagedFiles(t, way1, pub, 30, false)

	way2 := filepath.Join(base, "router")
	out = adm("unmanaged", "create", "-name", "router", "-profile", "server", "-make-key", "-lifetime", "10d", "-out", way2)
	if !strings.Contains(out, "Warning: the private key of router") {
		t.Errorf("add (way 2):\n%s", out)
	}
	keyPEM, err := os.ReadFile(filepath.Join(way2, "router.key"))
	if err != nil {
		t.Fatal(err)
	}
	priv, _, _, err := cert.UnmarshalPrivateKeyFromPEM(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	routerPub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	checkUnmanagedFiles(t, way2, routerPub, 10, true)

	list := adm("device", "list")
	// The mark; the end of the certificate follows with the replicated issue log.
	for _, l := range strings.Split(list, "\n") {
		if (strings.HasPrefix(l, "simon ") || strings.HasPrefix(l, "router ")) && !strings.Contains(l, "(unmanaged") {
			t.Errorf("device list, line %q", l)
		}
	}
	// The renewal: a new certificate for the same key; with -key, the configuration has the key again.
	adm("unmanaged", "renew", "-lifetime", "20d", "-key", filepath.Join(way2, "router.key"), "-out", way2, "router")
	checkUnmanagedFiles(t, way2, routerPub, 20, true)
	if errOut := cliFails(t, "admin", "-yes", "-dir", filepath.Join(base, "laptop"), "unmanaged", "renew", "-lifetime", "91d",
		"simon"); !strings.Contains(errOut, "lifetime") {
		t.Errorf("renew over the gate: %s", errOut)
	}
}

// checkUnmanagedFiles checks ca.crt, host.crt and nebula.yml in dir: the certificate is for pub, signed by the CA
// bundle, with the lifetime in days; nebula.yml has the key inline (mode 0600) or the key path.
func checkUnmanagedFiles(t *testing.T, dir string, pub []byte, days int, inline bool) {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	hostPEM, err := os.ReadFile(filepath.Join(dir, "host.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := cert.NewCAPoolFromPEM(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(hostPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.VerifyCertificate(time.Now(), c); err != nil {
		t.Errorf("%s: the certificate does not verify: %v", dir, err)
	}
	if !bytes.Equal(c.PublicKey(), pub) {
		t.Errorf("%s: the certificate is for another key", dir)
	}
	if life := c.NotAfter().Sub(c.NotBefore()); life < time.Duration(days)*24*time.Hour-time.Hour ||
		life > time.Duration(days)*24*time.Hour+time.Hour {
		t.Errorf("%s: lifetime %v, want %d days", dir, life, days)
	}
	cfgFile := filepath.Join(dir, "nebula.yml")
	b, err := os.ReadFile(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		PKI struct {
			CA, Cert, Key     string
			DisconnectInvalid bool `yaml:"disconnect_invalid"`
		}
		StaticHostMap map[string][]string `yaml:"static_host_map"`
		Lighthouse    struct{ Hosts []string }
		Firewall      struct{ Inbound, Outbound []map[string]any }
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("%s: %v\n%s", cfgFile, err, b)
	}
	if cfg.PKI.Cert != string(hostPEM) || cfg.PKI.CA != string(caPEM) || !cfg.PKI.DisconnectInvalid ||
		len(cfg.Lighthouse.Hosts) != 1 || len(cfg.StaticHostMap[cfg.Lighthouse.Hosts[0]]) == 0 {
		t.Errorf("%s:\n%s", cfgFile, b)
	}
	if got := strings.Contains(cfg.PKI.Key, "BEGIN NEBULA X25519 PRIVATE KEY"); got != inline {
		t.Errorf("%s: key %q, inline %v", cfgFile, cfg.PKI.Key, inline)
	}
	if st, err := os.Stat(cfgFile); err != nil || (inline && (testplatform.UnixModes() && st.Mode().Perm() != 0o600)) {
		t.Errorf("%s: mode %v %v", cfgFile, st.Mode(), err)
	}
}
