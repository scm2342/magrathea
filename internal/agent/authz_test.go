package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/polkit"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// fakePolkit answers with res and counts the questions.
type fakePolkit struct {
	res   polkit.Result
	err   error
	asked []string
}

func (f *fakePolkit) Check(_ context.Context, _ polkit.Subject, action string, _ bool) (polkit.Result, error) {
	f.asked = append(f.asked, action)
	return f.res, f.err
}

// TestCallActionsCoverService (ADR-0070, P-03): each call of the socket has an action, and no entry is old; the
// debug consent needs the settings right.
func TestCallActionsCoverService(t *testing.T) {
	sd := localv1.File_magrathea_local_v1_local_proto.Services().ByName("LocalAgentService")
	seen := map[string]bool{}
	for i := 0; i < sd.Methods().Len(); i++ {
		p := "/" + string(sd.FullName()) + "/" + string(sd.Methods().Get(i).Name())
		seen[p] = true
		if _, ok := callActions[p]; !ok {
			t.Errorf("the call %s has no action", p)
		}
	}
	for p := range callActions {
		if !seen[p] {
			t.Errorf("an old entry %s", p)
		}
	}
	if callActions["/magrathea.local.v1.LocalAgentService/SetDebug"] != actionSettings {
		t.Error("the debug consent is not under the settings right")
	}
}

// stranger is the context of a call of another user (uid) of the process pid with its start time.
func stranger(uid, pid uint32, start uint64) context.Context {
	return context.WithValue(withPeer(context.Background(), "bob", unixUser(uid)), callerKey{}, caller{localUser: unixUser(uid), pid: pid, start: start})
}

func testAuthz(t *testing.T, pk polkitChecker) *Agent {
	t.Helper()
	dir := t.TempDir()
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet})
	a.own = unixUser(uint32(os.Getuid() + 1)) // the agent runs as another user
	a.authz.pk = pk
	a.authz.procStart = func(pid uint32) (uint64, uint32, error) { return 77, 4242, nil }
	return a
}

// TestAuthorize (ADR-0069, ADR-0070): polkit decides for another user; a "yes" without a password is kept, an
// interactive one not; an error, a refusal and a password are refusals; a new process with the same PID is refused
// (P-04); at most 4 checks at once for one user (P-15); without polkit, another user is refused.
func TestAuthorize(t *testing.T) {
	pk := &fakePolkit{res: polkit.Result{Authorized: true}}
	a := testAuthz(t, pk)
	ctx := stranger(4242, 100, 77)
	if err := a.authorize(ctx, actionJoin, false); err != nil || len(pk.asked) != 1 {
		t.Fatalf("polkit yes: %v %v", err, pk.asked)
	}
	if err := a.authorize(ctx, actionJoin, false); err != nil || len(pk.asked) != 1 {
		t.Errorf("not kept: %v %v", err, pk.asked)
	}
	a.authz.clearCache()
	_ = a.authorize(ctx, actionJoin, true)
	_ = a.authorize(ctx, actionJoin, true)
	if len(pk.asked) != 3 {
		t.Errorf("an interactive yes was kept: %v", pk.asked)
	}
	if err := a.authorize(stranger(4242, 100, 76), actionUse, false); err == nil {
		t.Error("another process with the same PID: granted")
	}
	a.authz.busy["4242"] = polkitMaxPerUser
	if err := a.authorize(ctx, actionUse, false); err == nil {
		t.Error("more than 4 checks at once: granted")
	}
	a.authz.busy["4242"] = 0
	for _, res := range []polkit.Result{{}, {Challenge: true}} {
		a.authz.clearCache()
		pk.res = res
		if err := a.authorize(ctx, actionUse, false); err == nil {
			t.Errorf("%+v: granted", res)
		}
	}
	pk.err = errors.New("no bus")
	if err := a.authorize(ctx, actionUse, false); err == nil {
		t.Error("an error of polkit: granted")
	}
	b := testAuthz(t, nil)
	if err := b.authorize(ctx, actionUse, false); err == nil {
		t.Error("no polkit: another user granted")
	}
}

// TestAuthorizeGroups (P-08): root, the user of the agent and the members of the groups without polkit; the
// members of the socket group do not get the settings; nobody gets an action "-other" by a group.
func TestAuthorizeGroups(t *testing.T) {
	unixOnly(t)
	a := testAuthz(t, nil)
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	g, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Skip(err)
	}
	a.opt.SocketGroup = g.Name
	uid, _ := strconv.ParseUint(me.Uid, 10, 32)
	ctx := stranger(uint32(uid), 100, 77)
	if err := a.authorize(ctx, actionJoin, false); err != nil {
		t.Errorf("a member of the socket group: %v", err)
	}
	if err := a.authorize(ctx, actionSettings, false); err == nil {
		t.Error("a member of the socket group got the settings (the debug consent)")
	}
	if err := a.authorize(ctx, actionForgetOther, false); err == nil {
		t.Error("a member of the group got forget-other")
	}
	a.opt.SettingsGroup = g.Name
	if err := a.authorize(ctx, actionSettings, false); err != nil {
		t.Errorf("a member of the settings group: %v", err)
	}
	if err := a.authorize(stranger(0, 1, 1), actionForgetOther, false); err != nil {
		t.Errorf("root: %v", err)
	}
}

// TestAuthorizeCalls: an unknown call is refused; a refused call does not reach the handler.
func TestAuthorizeCalls(t *testing.T) {
	a := testAuthz(t, nil)
	reached := false
	h := a.authorizeCalls(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	for path, want := range map[string]int{"/magrathea.local.v1.LocalAgentService/Unknown": http.StatusNotFound,
		"/magrathea.local.v1.LocalAgentService/GetStatus": http.StatusForbidden} {
		r := httptest.NewRequestWithContext(stranger(4242, 100, 77), http.MethodPost, path, strings.NewReader("{}"))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || reached {
			t.Errorf("%s: %d (reached %v)", path, w.Code, reached)
		}
	}
}

// TestProbePolkit: when polkit does not answer (or does not know the actions), the agent uses the groups only.
func TestProbePolkit(t *testing.T) {
	a := testAuthz(t, &fakePolkit{err: errors.New("Action org.magrathea.agent.use is not registered")})
	a.probePolkit(context.Background())
	if a.authz.pk != nil {
		t.Error("polkit kept after an error")
	}
	b := testAuthz(t, &fakePolkit{res: polkit.Result{Authorized: true}})
	b.probePolkit(context.Background())
	if b.authz.pk == nil {
		t.Error("polkit dropped after an answer")
	}
}

// TestInteractiveHeaderName: the header of the frontends (internal/admin) is the header of the agent.
func TestInteractiveHeaderName(t *testing.T) {
	if InteractiveHeader != "Magrathea-Interactive" {
		t.Fatal("change internal/admin/device.go (interactiveHeader) too")
	}
}

// TestAuthorizeCallsMessage (a regression of 75a3e0f, the VM test settings): a refused call is a Connect error with
// the reason, so that the frontend shows it ("needs root or the group magrathea-settings"), not only "403 Forbidden".
func TestAuthorizeCallsMessage(t *testing.T) {
	a := testAuthz(t, nil)
	a.authz.joinedRule = false // the text of the groups (Windows: TestJoinedUserRule)
	a.opt.SettingsGroup = "magrathea-settings"
	h := a.authorizeCalls(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := httptest.NewRequestWithContext(stranger(4242, 100, 77), http.MethodPost,
		"/magrathea.local.v1.LocalAgentService/SetOverride", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	body := w.Body.String()
	if w.Code != http.StatusForbidden || !strings.Contains(body, `"code":"permission_denied"`) ||
		!strings.Contains(body, "magrathea-settings") {
		t.Errorf("the refusal: %d %s", w.Code, body)
	}
}

// TestSignFirstCredentials (S-71, SR-2026-12-03): the first credentials of a user (a credential change without a
// session) are signed only for root, the user of the agent, the members of the socket group and the user who joined
// the host; another caller (with polkit: each user of an active local session) is refused without polkit's
// credential-other.
func TestSignFirstCredentials(t *testing.T) {
	a := testAuthz(t, nil)
	a.state = &State{DeviceID: "dev_1"}
	a.sign, _, _ = sign.GenerateEd25519()
	body, _ := proto.Marshal(&raftv1.CredentialChange{Version: 1, DeviceId: "dev_1", UserId: "usr_alice"})
	call := func(ctx context.Context) error {
		_, err := (&localService{a}).Sign(ctx, connect.NewRequest(&localv1.SignRequest{Purpose: string(sign.PurposeCredential),
			Body: body}))
		return err
	}
	if err := call(stranger(4242, 100, 77)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("another user of the host: %v", err)
	}
	a.state.JoinedBy = "4242"
	if err := call(stranger(4242, 100, 77)); err != nil {
		t.Errorf("the user who joined the host: %v", err)
	}
	if err := call(stranger(0, 100, 77)); err != nil {
		t.Errorf("root: %v", err)
	}
}

// TestSignConsent (S-130, SR-2026-12-04b): the agent signs an acceptance (purpose consent) only for this device and
// in version 1; a body of another device or another version is refused before the session check.
func TestSignConsent(t *testing.T) {
	a := testAuthz(t, nil)
	a.state = &State{DeviceID: "dev_1"}
	a.sign, _, _ = sign.GenerateEd25519()
	for name, acc := range map[string]*signv1.Acceptance{
		"another device":  {Version: 1, DeviceId: "dev_2", UserId: "usr_alice"},
		"another version": {Version: 2, DeviceId: "dev_1", UserId: "usr_alice"},
	} {
		body, _ := proto.Marshal(acc)
		_, err := (&localService{a}).Sign(stranger(0, 0, 77), connect.NewRequest(&localv1.SignRequest{
			Purpose: string(sign.PurposeConsent), Body: body}))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestS600RefusedCallLogged (S-600): a refused call on the agent socket gives a log line with the call, the user and the
// action, at most one each 10 seconds for each user.
func TestS600RefusedCallLogged(t *testing.T) {
	a := testAuthz(t, nil)
	var buf bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&buf, nil))
	now := time.Now()
	a.authz.now = func() time.Time { return now }
	h := a.authorizeCalls(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	refuse := func(uid uint32) {
		t.Helper()
		r := httptest.NewRequestWithContext(stranger(uid, 100, 77), http.MethodPost,
			"/magrathea.local.v1.LocalAgentService/SetOverride", strings.NewReader("{}"))
		w := httptest.NewRecorder()
		if h.ServeHTTP(w, r); w.Code != http.StatusForbidden {
			t.Fatalf("the call: %d", w.Code)
		}
	}
	lines := func() int { return strings.Count(buf.String(), "\n") }
	for range 20 {
		refuse(77)
	}
	if out := buf.String(); lines() != 1 || !strings.Contains(out, "SetOverride") || !strings.Contains(out, "user=77") ||
		!strings.Contains(out, "action=") {
		t.Fatalf("the log after 20 refused calls: %q, want one line with the call, the user and the action", out)
	}
	refuse(78)
	if lines() != 2 {
		t.Errorf("another user: %d lines, want 2", lines())
	}
	now = now.Add(11 * time.Second)
	refuse(77)
	if lines() != 3 {
		t.Errorf("after 11 seconds: %d lines, want 3", lines())
	}
}

// TestS614RefusedInHandlerLogged (S-614): the refusal of a second check in a handler (an action for another user) also
// gives a log line, with the call of the socket.
func TestS614RefusedInHandlerLogged(t *testing.T) {
	a := testAuthz(t, nil)
	var buf bytes.Buffer
	a.log = slog.New(slog.NewTextHandler(&buf, nil))
	for i, right := range []func(ctx context.Context) error{
		func(ctx context.Context) error { return a.joinerRight(ctx, false, actionForgetOther) },
		func(ctx context.Context) error { return a.otherRight(ctx, actionServiceOther, false) },
		func(ctx context.Context) error { return a.grantRight(ctx, false) },
		func(ctx context.Context) error { return a.publishConsent(ctx, false, false) },
	} {
		buf.Reset()
		ctx := context.WithValue(stranger(uint32(90+i), 100, 77), callKey{}, "/magrathea.local.v1.LocalAgentService/Forget")
		if err := right(ctx); err == nil {
			t.Fatalf("%d: a stranger is permitted", i)
		}
		if out := buf.String(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "call=Forget") ||
			!strings.Contains(out, "action=") {
			t.Errorf("%d: the log of the refusal: %q", i, out)
		}
	}
}
