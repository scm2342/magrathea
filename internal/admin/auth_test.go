package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/testplatform"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/servernode"
	"github.com/scm2342/magrathea/internal/sign"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestMain(m *testing.M) {
	apiclient.DialTimeout = 200 * time.Millisecond
	os.Exit(m.Run())
}

// owner starts a node, joins the owner's device and returns a client for the operating-system user alice.
func owner(t *testing.T) *Client { t.Helper(); return ownerWith(t, nil) }

// ownerWith is owner with an offline root (nil: none).
func ownerWith(t *testing.T, root sign.Signer) *Client { t.Helper(); return ownerNode(t, root).c }

// firstNode is the node of ownerNode and the client of the owner.
type firstNode struct {
	c           *Client
	addr        string // host:port of the API
	fingerprint string // hex
	dir         string // the data directory of the node
	stop        func() // stops the node
	joinText    string // the join text of the owner (its descriptor: the node, the endpoint, the pins)
}

func ownerNode(t *testing.T, root sign.Signer) *firstNode {
	t.Helper()
	return ownerNodeOpts(t, root, nil)
}

// ownerNodeOpts is ownerNode with changes of the run options of the node.
func ownerNodeOpts(t *testing.T, root sign.Signer, edit func(*servernode.RunOptions)) *firstNode {
	t.Helper()
	needServerNode(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	var opts servernode.RunOptions
	if edit != nil {
		edit(&opts) // the size of the log segments: init makes the first one
	}
	res, err := servernode.Init(context.Background(), servernode.InitOptions{Dir: dir, Logger: quiet, RaftSegmentSize: opts.RaftSegmentSize,
		Network: server.NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Endpoints: []string{"192.0.2.1:4242"},
			Cidr4: netip.MustParsePrefix("10.87.0.0/16"), Root: root},
		NodeConfig: servernode.NodeConfig{Listen: addr, APIEndpoints: []string{"https://" + addr}, VoterUnreachableLimit: "4s",
			NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	leader := make(chan struct{})
	go func() {
		o := servernode.RunOptions{Logger: quiet, OnLeader: func() { close(leader) }}
		if edit != nil {
			edit(&o)
		}
		done <- servernode.RunWith(ctx, dir, o)
	}()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	// The node accepts changes only after its election (some seconds on a slow disk).
	select {
	case <-leader:
	case err := <-done:
		done <- err // stop reads it again
		t.Fatalf("server: %v", err)
	case <-time.After(3 * time.Minute): // E-05: an election under the load of check
		t.Fatal("the server node did not become the leader")
	}
	waitReport(t, dir)
	adir := t.TempDir()
	a := agent.New(agent.Options{Dir: adir, NebulaSocket: filepath.Join(adir, "neb.sock"), Log: quiet})
	if _, err := a.Join(context.Background(), res.JoinText, "laptop", "linux", func(agent.Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	return &firstNode{c: newClient(t, a, "alice"), addr: addr, fingerprint: hex.EncodeToString(res.Network.Fingerprint), dir: dir,
		stop: stop, joinText: res.JoinText}
}

// waitReport waits until the node of dir reported its features (plans/23): before, the feature gate refuses the
// operations of newer releases (for example a token with a proof key, F21), as in a real network.
func waitReport(t *testing.T, dir string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "state.db")+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		var n int
		if db.QueryRow(`SELECT count(*) FROM node_versions`).Scan(&n) == nil && n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the node did not report its features")
		}
	}
}

func newClient(t *testing.T, a *agent.Agent, osUser string) *Client {
	t.Helper()
	c, err := New(context.Background(), &Direct{Agent: a, OSUser: osUser})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func code(seed []byte, offset int) string {
	return credential.TOTPCode(seed, uint64(int(credential.TOTPStep(time.Now()))+offset))
}

func TestCredentialsAndSessions(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	const password = "correct horse battery staple"
	seed, _ := credential.NewTOTPSeed(rand.Reader)

	if err := c.Login(ctx, "alice", password, code(seed, 0), ""); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("login without credentials: %v", err)
	}
	if _, err := c.SetCredentials(ctx, Credentials{Password: password, TOTPSeed: seed, TOTPCode: "000000"}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("setup with a wrong confirmation code: %v", err)
	}
	if _, err := c.SetCredentials(ctx, Credentials{Password: password, TOTPSeed: []byte("x")}); err == nil {
		t.Fatal("setup without a confirmation accepted")
	}
	codes, err := c.SetCredentials(ctx, Credentials{Password: password, TOTPSeed: seed, TOTPCode: code(seed, 0), NewRecoveryCodes: true})
	if err != nil || len(codes) != 10 {
		t.Fatalf("setup: %v", err)
	}
	if _, err := c.SetCredentials(ctx, Credentials{Password: "another long password"}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("change without a session: %v", err)
	}
	if err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		_, err := s.ListDevices(ctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
		return err
	}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("admin without a session: %v", err)
	}

	for name, args := range map[string][3]string{
		"wrong password":   {"wrong password!!", code(seed, 0), ""},
		"wrong code":       {password, "123456", ""},
		"no second factor": {password, "", ""},
	} {
		if err := c.Login(ctx, "alice", args[0], args[1], args[2]); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Four failures (also the first login without credentials): the next attempt has a delay (plans/02).
	if err := c.Login(ctx, "alice", password, code(seed, 0), ""); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("login after four failures: %v, want a delay", err)
	}
	time.Sleep(1100 * time.Millisecond)
	used := code(seed, 0) // the replay below uses the same code, also when the TOTP step changes in between
	if err := c.Login(ctx, "alice", password, used, ""); err != nil {
		t.Fatalf("login: %v", err)
	}
	session := c.Session
	who, err := c.WhoAmI(ctx)
	if err != nil || who.GetSession() == nil || who.GetSession().GetOsUser() != "alice" || who.GetNetworkName() == "" {
		t.Fatalf("whoami: %+v %v", who, err)
	}
	// The same code a second time: replay (plans/13).
	other := newClient(t, c.dev.(*Direct).Agent, "alice")
	if err := other.Login(ctx, "alice", password, used, ""); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("TOTP replay: %v", err)
	}
	// The session for another operating-system user on the same device: not used (release 0.16.1: the request goes
	// on without it; a procedure that needs a session refuses with the reason).
	mallory := newClient(t, c.dev.(*Direct).Agent, "mallory")
	mallory.Session = session
	if who, err := mallory.WhoAmI(ctx); err != nil || who.GetSession() != nil {
		t.Errorf("session of another os user: %v %v", who.GetSession(), err)
	}
	if _, err := mallory.Devices(ctx); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("session of another os user, a procedure that needs a session: %v", err)
	}
	// A change with the step-up of the login.
	if _, err := c.SetCredentials(ctx, Credentials{Password: "another long password"}); err != nil {
		t.Fatalf("password change with the step-up: %v", err)
	}
	if err := c.StepUp(ctx, "another long password", code(seed, 1)); err != nil {
		t.Errorf("step-up: %v", err)
	}
	// Recovery codes work once.
	r := newClient(t, c.dev.(*Direct).Agent, "alice")
	if err := r.Login(ctx, "alice", "another long password", "", codes[0]); err != nil {
		t.Fatalf("recovery login: %v", err)
	}
	if err := newClient(t, c.dev.(*Direct).Agent, "alice").Login(ctx, "alice", "another long password", "", codes[0]); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("second use of a recovery code: %v", err)
	}
	// Logout revokes the session on the server.
	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	c.Session = session
	if who, err := c.WhoAmI(ctx); err != nil || who.GetSession() != nil {
		t.Errorf("revoked session: %v %v", who.GetSession(), err)
	}
	if _, err := c.Devices(ctx); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("revoked session, a procedure that needs a session: %v", err)
	}

	// The audit log (plans/11): the node replicates its local log some seconds after an event. A delayed attempt
	// is not a failed login (it did not check the credentials).
	if err := r.Login(ctx, "alice", "another long password", "", codes[1]); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"device.enrolled": 1, "credential.set": 2, "login": 3, "login.failed": 6, "step_up": 1, "logout": 1,
		"device.confirmed": 1} // release 0.28: the first login of the owner on the device confirms it
	var got map[string]int
	for i := 0; i < 100; i++ {
		events, err := r.AuditEvents(ctx, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		got = map[string]int{}
		for _, e := range events {
			got[e.GetAction()]++
		}
		if fmt.Sprint(got) == fmt.Sprint(want) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("audit events %v, want %v", got, want)
}

// TestAgentSocket: a frontend acts through the agent socket (plans/13). The agent signs only for a valid session
// of the calling operating-system user, and only bodies that it knows.
func TestAgentSocket(t *testing.T) {
	direct := owner(t)
	a := direct.dev.(*Direct).Agent
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "agent.sock")
	go func() { _ = a.ServeSocket(ctx, path, "") }()
	var sock *Socket
	var err error
	for i := 0; i < 50; i++ {
		if sock, err = DialSocket(ctx, path); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(ctx, sock)
	if err != nil {
		t.Fatal(err)
	}
	me := c.OSUser
	if me == "" {
		t.Fatal("the agent did not report the operating-system user")
	}
	// The status of the device (plans/20) without a session; the test has no Nebula.
	st, err := c.LocalStatus(ctx)
	if err != nil || st.GetDeviceId() == "" || st.GetDeviceName() == "" || st.GetNebulaRunning() || st.GetNebulaError() == "" {
		t.Errorf("status through the socket: %+v %v", st, err)
	}
	const password = "correct horse battery staple"
	seed, _ := credential.NewTOTPSeed(rand.Reader)
	if _, err := c.SetCredentials(ctx, Credentials{Password: password, TOTPSeed: seed, TOTPCode: code(seed, 0)}); err != nil {
		t.Fatalf("first credentials through the socket: %v", err)
	}
	if _, err := c.Submit(ctx); connect.CodeOf(err) != connect.CodeUnauthenticated && connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("change without a session: %v", err)
	}
	if err := c.Login(ctx, "alice", password, code(seed, 0), ""); err != nil {
		t.Fatalf("login through the socket: %v", err)
	}
	who, err := c.WhoAmI(ctx)
	if err != nil || who.GetSession().GetOsUser() != me {
		t.Fatalf("whoami: %+v %v", who, err)
	}
	gid, _ := c.NewID("grp")
	if _, err := c.Submit(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "eng"})); err != nil {
		t.Fatalf("change set through the socket: %v", err)
	}

	// The session of another operating-system user: the agent refuses to sign.
	mallory := newClient(t, a, "mallory")
	if err := mallory.Login(ctx, "alice", password, code(seed, 1), ""); err != nil {
		t.Fatal(err)
	}
	cs := &raftv1.ChangeSet{Version: 1, Id: gid, NetworkId: c.networkID, AuthorUserId: who.GetUserId()}
	if _, err := sock.Sign(ctx, sign.PurposeChangeSet, cs, mallory.Session); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("change set with the session of another os user: %v", err)
	}
	if _, err := sock.Sign(ctx, sign.PurposeChangeSet, cs, nil); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("change set without a session: %v", err)
	}
	for _, p := range []sign.Purpose{sign.PurposeManifest, sign.PurposeRaftCommand, sign.PurposeRequest, sign.PurposeEnroll} {
		if _, err := sock.Sign(ctx, p, cs, c.Session); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("purpose %s: %v", p, err)
		}
	}
	h := sha256.Sum256(nil)
	if _, err := sock.Local().SignRequestHeader(ctx, connect.NewRequest(&localv1.SignRequestHeaderRequest{Method: "POST",
		Path: "/other.Service/Call", BodySha256: h[:]})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("request outside the API: %v", err)
	}
	if err := c.Logout(ctx); err != nil {
		t.Errorf("logout through the socket: %v", err)
	}
}

// TestFourEyes: a high change of an owner waits for a second admin, who sees it and approves it (plans/19).
func TestFourEyes(t *testing.T) {
	alice, bob, carolID := twoAdmins(t, nil)
	ctx := context.Background()
	// A high change (disable a user) waits for Bob.
	_, err := alice.Submit(ctx, Op(&raftv1.SetUserState{UserId: carolID, State: "disabled"}))

	var pe *ProposedError
	if !errors.As(err, &pe) {
		t.Fatalf("high change: %v, want a proposal", err)
	}
	list, err := bob.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_UNSPECIFIED)
	if err != nil || len(list) != 1 || list[0].GetEffects().GetRiskClass() != apiv1.RiskClass_RISK_CLASS_HIGH {
		t.Fatalf("proposals for bob: %v %v", list, err)
	}
	var reviewed *apiv1.Effects
	bob.Confirm = func(e *apiv1.Effects) error { reviewed = e; return nil }
	r, err := bob.Decide(ctx, pe.ID, true)
	if err != nil || r.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED || r.GetRevision() == 0 {
		t.Fatalf("bob approves: %v %v", r, err)
	}
	if reviewed == nil || len(reviewed.GetEffectsHash()) != 32 {
		t.Error("bob did not see the review")
	}
	users, err := userStates(ctx, alice)
	if err != nil || users["carol"] != "disabled" {
		t.Errorf("carol: %v %v", users, err)
	}
	// A rejection by Bob ends a proposal.
	_, err = alice.Submit(ctx, Op(&raftv1.SetUserRoles{UserId: carolID, Roles: []string{"viewer"}}))
	if !errors.As(err, &pe) {
		t.Fatalf("critical change: %v, want a proposal", err)
	}
	if r, err := bob.Decide(ctx, pe.ID, false); err != nil || r.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED {
		t.Errorf("bob rejects: %v %v", r, err)
	}
	if _, err := bob.Decide(ctx, pe.ID, true); err == nil {
		t.Error("approval of a rejected change set")
	}
}

func userStates(ctx context.Context, c *Client) (map[string]string, error) {
	out := map[string]string{}
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListUsers(ctx, connect.NewRequest(&apiv1.ListUsersRequest{}))
		if err != nil {
			return err
		}
		for _, u := range resp.Msg.GetUsers() {
			out[u.GetLogin()] = u.GetState()
		}
		return nil
	})
	return out, err
}

// twoAdmins starts a network (with an offline root, or none), with Alice (owner) and Bob (admin), both logged in
// with a step-up, and a user Carol without roles (plans/19).
// setupLogin sets the first credentials of the user of c and logs in.
func setupLogin(t *testing.T, c *Client, login string) {
	t.Helper()
	ctx := context.Background()
	seed, _ := credential.NewTOTPSeed(rand.Reader)
	if _, err := c.SetCredentials(ctx, Credentials{Password: "a long password for " + login, TOTPSeed: seed,
		TOTPCode: code(seed, 0)}); err != nil {
		t.Fatalf("%s setup: %v", login, err)
	}
	if err := c.Login(ctx, login, "a long password for "+login, code(seed, 1), ""); err != nil {
		t.Fatalf("%s login: %v", login, err)
	}
	usedCodes.Lock()
	usedCodes.seeds[c], usedCodes.last[c] = seed, credential.TOTPStep(time.Now())+1
	usedCodes.Unlock()
}

// usedCodes has the seed of each client and the last TOTP step that the tests used: the node refuses a step at or
// before the last one (replay).
var usedCodes = struct {
	sync.Mutex
	seeds map[*Client][]byte
	last  map[*Client]uint64
}{seeds: map[*Client][]byte{}, last: map[*Client]uint64{}}

// freshCode is a TOTP code of the client after the last used step; it waits when that step is not valid yet.
func freshCode(t *testing.T, c *Client) string {
	t.Helper()
	usedCodes.Lock()
	seed, last := usedCodes.seeds[c], usedCodes.last[c]
	usedCodes.Unlock()
	if seed == nil {
		t.Fatal("no setupLogin for this client")
	}
	step := last + 1
	for credential.TOTPStep(time.Now())+1 < step { // the node accepts the steps now-1 to now+1
		time.Sleep(time.Second)
	}
	step = max(step, credential.TOTPStep(time.Now())-1)
	usedCodes.Lock()
	usedCodes.last[c] = step
	usedCodes.Unlock()
	return credential.TOTPCode(seed, step)
}

// approveHuman approves a change set with a step-up for it (F31: an MCP proposal needs it).
func approveHuman(t *testing.T, c *Client, login, id string) (*apiv1.ApproveChangeSetResponse, error) {
	t.Helper()
	ctx := context.Background()
	g, err := c.ChangeSet(ctx, id)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(g.GetChangeSet().GetBody())
	if err := c.StepUpFor(ctx, h[:], "a long password for "+login, freshCode(t, c)); err != nil {
		t.Fatalf("step-up for %s: %v", id, err)
	}
	return c.Decide(ctx, id, true)
}

// joinWith enrolls a new device with the join text and returns its client for the operating-system user.
func joinWith(t *testing.T, text, name, osUser string) *Client {
	t.Helper()
	dir := t.TempDir()
	a := agent.New(agent.Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet})
	if _, err := a.Join(context.Background(), text, name, "linux", func(agent.Confirmation) bool { return true }); err != nil {
		t.Fatalf("join %s: %v", name, err)
	}
	return newClient(t, a, osUser)
}

// invite makes a user with the roles (by the owner alice), enrolls a device of the user, and logs the user in.
func invite(t *testing.T, alice *Client, login string, roles ...string) (*Client, string) {
	t.Helper()
	ctx := context.Background()
	id, _ := alice.NewID(ids.User)
	tokID, _ := alice.NewID(ids.Token)
	token, _ := server.NewToken(rand.Reader)
	h := sha256.Sum256([]byte(token))
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateUser{Id: id, Login: login, DisplayName: login, Roles: roles}),
		Op(&raftv1.CreateToken{Id: tokID, Hash: h[:], Kind: "user", UserId: id, ApprovalMode: "auto", MaxUses: 1,
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: joindesc.TokenProofKey(token).Public().Key})); err != nil {
		t.Fatalf("%s: %v", login, err)
	}
	text, err := alice.JoinDescriptor(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	c := joinWith(t, text, login+"-pc", login)
	setupLogin(t, c, login)
	return c, id
}

func twoAdmins(t *testing.T, root sign.Signer) (*Client, *Client, string) {
	t.Helper()
	alice := ownerWith(t, root)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	// Bob becomes an admin (critical: with one admin, Alice alone with her step-up).
	bob, _ := invite(t, alice, "bob", "admin")
	carolID, _ := alice.NewID(ids.User)
	if _, err := alice.Submit(ctx, Op(&raftv1.CreateUser{Id: carolID, Login: "carol", DisplayName: "Carol"})); err != nil {
		t.Fatal(err)
	}
	return alice, bob, carolID
}

// TestBreakGlassAPI: Alice approves a high change alone with the offline root (ADR-0035); the node records an alert.
func TestBreakGlassAPI(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	alice, _, carolID := twoAdmins(t, sign.NewEd25519Signer(priv))
	ctx := context.Background()
	_, err := alice.Submit(ctx, Op(&raftv1.SetUserState{UserId: carolID, State: "disabled"}))
	var pe *ProposedError
	if !errors.As(err, &pe) {
		t.Fatalf("high change: %v, want a proposal", err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := alice.BreakGlass(ctx, pe.ID, rootSigner(other)); err == nil {
		t.Fatal("break-glass with another key")
	}
	r, err := alice.BreakGlass(ctx, pe.ID, rootSigner(priv))
	if err != nil || r.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("break-glass: %v %v", r, err)
	}
	if users, err := userStates(ctx, alice); err != nil || users["carol"] != "disabled" {
		t.Errorf("carol: %v %v", users, err)
	}
}

// TestAddDeviceWithoutRole (question 85): a user without a role creates a token for the own next device; the
// device waits as pending until an admin approves it. The user can not get the descriptor of another token.
func TestAddDeviceWithoutRole(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	pat, _ := invite(t, alice, "pat")

	nd, err := pat.PrepareAddDevice(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if nd.Mode != "approval" || nd.Effects.GetRiskClass() != apiv1.RiskClass_RISK_CLASS_LOW {
		t.Fatalf("mode %s, risk %v", nd.Mode, nd.Effects.GetRiskClass())
	}
	text, err := nd.Create(ctx)
	if err != nil {
		t.Fatalf("add device: %v", err)
	}
	joinWith(t, text, "pat-phone", "pat")
	devs, err := alice.Devices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if devs[0].GetName() != "pat-phone" || devs[0].GetState() != apiv1.DeviceState_DEVICE_STATE_PENDING {
		t.Fatalf("first device %s %v, want pat-phone pending", devs[0].GetName(), devs[0].GetState())
	}

	// The token of an admin: pat can not get its descriptor.
	and, err := alice.PrepareAddDevice(ctx, time.Hour)
	if err != nil || and.Mode != "auto" {
		t.Fatalf("admin token: %v, mode %v", err, and)
	}
	if _, err := and.Submit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pat.JoinDescriptor(ctx, and.token); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("descriptor of the token of another user: %v", err)
	}
}

// TestProposeWithoutApproval (plans/22, question 91): a change set proposed without an approval waits for its
// author, with its origin; the author applies it with an approval.
func TestProposeWithoutApproval(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	gid, _ := alice.NewID(ids.Group)
	p, err := alice.Prepare(ctx, Op(&raftv1.CreateGroup{Id: gid, Name: "from-ai"}))
	if err != nil {
		t.Fatal(err)
	}
	id, err := p.Propose(ctx, "mcp: test client")
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	list, err := alice.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED)
	if err != nil || len(list) != 1 {
		t.Fatalf("proposals: %v %v", list, err)
	}
	d := Decode(list[0])
	who, _ := alice.WhoAmI(ctx)
	if d.CS.GetId() != id || d.CS.GetOrigin() != "mcp: test client" || len(d.Approvals) != 0 || !d.WaitsFor(who.GetUserId()) {
		t.Fatalf("proposal %+v, waits for alice %v", d.CS, d.WaitsFor(who.GetUserId()))
	}
	// F31: the session alone (a process of the user) does not approve an MCP proposal.
	if _, err := alice.Decide(ctx, id, true); err == nil || !strings.Contains(err.Error(), "step-up for this change set") {
		t.Fatalf("an approval with the session alone: %v", err)
	}
	resp, err := approveHuman(t, alice, "alice", id)
	if err != nil || resp.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("approval of the author: %+v %v", resp, err)
	}
	if _, err := alice.GroupID(ctx, "from-ai"); err != nil {
		t.Errorf("group after the approval: %v", err)
	}
	// The audit log is replicated some seconds later.
	found := false
	var err2 error
	for deadline := time.Now().Add(15 * time.Second); !found && time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		var events []*apiv1.AuditEvent
		events, err2 = alice.AuditEvents(ctx, time.Now().Add(-time.Hour))
		for _, e := range events {
			found = found || (e.GetAction() == "change_set.proposed" && strings.Contains(e.GetDetailsJson(), "mcp: test client"))
		}
	}
	if !found {
		t.Errorf("no audit event with the origin (%v)", err2)
	}
}

// TestJoinTokenProposal (plans/22, question 90): an MCP proposal of a join token keeps the value on this device
// (mode 0600); the join text exists only after the approval, and a device joins with it.
func TestJoinTokenProposal(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MAGRATHEA_TOKEN_DIR", filepath.Join(dir, "tokens"))
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	who, _ := alice.WhoAmI(ctx)
	tokID, chg, e, err := alice.ProposeJoinToken(ctx, "mcp: test client", &raftv1.CreateToken{Kind: "user",
		UserId: who.GetUserId(), ApprovalMode: "auto", MaxUses: 1}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if e.GetRiskClass() != apiv1.RiskClass_RISK_CLASS_LOW {
		t.Errorf("risk %v", e.GetRiskClass())
	}
	st, err := os.Stat(filepath.Join(dir, "tokens", tokID))
	if err != nil || (testplatform.UnixModes() && st.Mode().Perm() != 0o600) {
		t.Fatalf("token file: %v %v", st, err)
	}
	if _, err := alice.JoinTextFor(ctx, tokID); err == nil {
		t.Fatal("a join text before the approval")
	}
	if resp, err := approveHuman(t, alice, "alice", chg); err != nil || resp.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("approval: %v %v", resp, err)
	}
	g, err := alice.ChangeSet(ctx, chg)
	if err != nil {
		t.Fatal(err)
	}
	texts := alice.JoinTexts(ctx, Decode(g))
	if !strings.HasPrefix(texts[tokID], "MGJ1:") {
		t.Fatalf("join texts %v", texts)
	}
	phone := joinWith(t, texts[tokID], "phone", "alice")
	if who, err := phone.WhoAmI(ctx); err != nil || who.GetLogin() != "alice" {
		t.Errorf("the new device: %v %v", who, err)
	}
	// Another device has not the value.
	t.Setenv("MAGRATHEA_TOKEN_DIR", filepath.Join(dir, "other"))
	if _, err := alice.JoinTextFor(ctx, tokID); !errors.Is(err, ErrNoToken) {
		t.Errorf("another token directory: %v", err)
	}
}

// TestRebase (plans/11, plans/22): of two proposals, the approval of the first makes the second a conflict; its
// author proposes it again at the current revision, with the same origin, and approves it. The rebase withdraws the
// old change set (the owner, 2026-12-08: before, it stayed in conflict until it expired).
func TestRebase(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	propose := func(name string) string {
		t.Helper()
		gid, _ := alice.NewID(ids.Group)
		id, _, err := alice.ProposeOps(ctx, "mcp: test client", Op(&raftv1.CreateGroup{Id: gid, Name: name}))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second := propose("one"), propose("two")
	if _, err := approveHuman(t, alice, "alice", first); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Decide(ctx, second, true); err == nil || !strings.Contains(err.Error(), "is conflict") {
		t.Fatalf("approval of the second: %v", err)
	}
	if _, _, err := alice.Rebase(ctx, first); err == nil {
		t.Error("rebase of an applied change set")
	}
	again, _, err := alice.Rebase(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	g, err := alice.ChangeSet(ctx, again)
	if err != nil || g.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED || Decode(g).CS.GetOrigin() != "mcp: test client" {
		t.Fatalf("the rebased change set: %v %v", g, err)
	}
	if old, err := alice.ChangeSet(ctx, second); err != nil || old.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED {
		t.Errorf("the old change set after the rebase: %v %v", old.GetState(), err)
	}
	if resp, err := approveHuman(t, alice, "alice", again); err != nil || resp.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("approval after the rebase: %v %v", resp, err)
	}
	if _, err := alice.GroupID(ctx, "two"); err != nil {
		t.Error(err)
	}
	// S-302 (SR-2026-12-13c): a proposal in conflict counts in the limit of open proposals until it is withdrawn or
	// rebased; a rebase at the limit withdraws the old one first, so that the new one fits.
	var full []string
	for i := range 10 {
		full = append(full, propose(fmt.Sprintf("full%d", i)))
	}
	if _, err := alice.Decide(ctx, full[9], false); err != nil { // a place for a change of the revision
		t.Fatal(err)
	}
	if _, err := approveHuman(t, alice, "alice", propose("bump")); err != nil {
		t.Fatal(err)
	}
	propose("fill") // 9 in conflict and 1 on the current revision: the limit
	gid, _ := alice.NewID(ids.Group)
	if _, _, err := alice.ProposeOps(ctx, "mcp: test client", Op(&raftv1.CreateGroup{Id: gid, Name: "over"})); err == nil ||
		!strings.Contains(err.Error(), "open proposals") {
		t.Fatalf("a proposal over the limit: %v", err)
	}
	rebased, _, err := alice.Rebase(ctx, full[0])
	if err != nil {
		t.Fatalf("a rebase at the limit: %v", err)
	}
	if old, err := alice.ChangeSet(ctx, full[0]); err != nil || old.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_REJECTED {
		t.Errorf("the old change set after a rebase at the limit: %v %v", old.GetState(), err)
	}
	if g, err := alice.ChangeSet(ctx, rebased); err != nil || g.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED {
		t.Errorf("the rebased change set at the limit: %v %v", g.GetState(), err)
	}
}

// TestDecideReviewed (S-92, SR-2026-12-04): the approval signs only the change set of the review. A node that answers
// another body for the ID than the review showed gets no approval: the client compares the hash of the body.
func TestDecideReviewed(t *testing.T) {
	alice, bob, carolID := twoAdmins(t, nil)
	ctx := context.Background()
	var a, b *ProposedError
	if _, err := alice.Submit(ctx, Op(&raftv1.SetUserState{UserId: carolID, State: "disabled"})); !errors.As(err, &a) {
		t.Fatalf("first proposal: %v", err)
	}
	if _, err := alice.Submit(ctx, Op(&raftv1.SetUserRoles{UserId: carolID, Roles: []string{"viewer"}})); !errors.As(err, &b) {
		t.Fatalf("second proposal: %v", err)
	}
	list, err := bob.ChangeSets(ctx, apiv1.ChangeSetState_CHANGE_SET_STATE_UNSPECIFIED)
	if err != nil {
		t.Fatal(err)
	}
	hashes := map[string][]byte{}
	for _, g := range list {
		d := Decode(g)
		hashes[d.CS.GetId()] = d.BodyHash()
	}
	if len(hashes[a.ID]) != 32 || len(hashes[b.ID]) != 32 {
		t.Fatalf("hashes of the review: %x %x", hashes[a.ID], hashes[b.ID])
	}
	// The review showed B, the node gives A for the ID: no approval.
	if _, err := bob.DecideReviewed(ctx, a.ID, hashes[b.ID], true); err == nil ||
		!strings.Contains(err.Error(), "changed since the review") {
		t.Fatalf("approval with the hash of another body: %v", err)
	}
	g, err := bob.ChangeSet(ctx, a.ID)
	if err != nil || g.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED || len(g.GetApprovals()) != 1 {
		t.Fatalf("after the refusal: %v, %d approvals, %v", g.GetState(), len(g.GetApprovals()), err)
	}
	r, err := bob.DecideReviewed(ctx, a.ID, hashes[a.ID], true)
	if err != nil || r.GetState() != apiv1.ChangeSetState_CHANGE_SET_STATE_APPLIED {
		t.Fatalf("approval of the reviewed body: %v %v", r, err)
	}
}
