package admin

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/oidcflow"
	"github.com/scm2342/magrathea/internal/oidctest"
	"google.golang.org/protobuf/proto"
)

// browser follows the authorization URL to the loopback redirect, as a browser with a live session at the IdP.
func browser(t *testing.T) func(string) error {
	return func(u string) error {
		resp, err := http.Get(u)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		t.Logf("browser: %s", strings.TrimSpace(string(body)))
		return nil
	}
}

func sessionAuth(t *testing.T, c *Client) (auth, stepUp []string) {
	t.Helper()
	s := &signv1.Session{}
	if err := proto.Unmarshal(c.Session.GetBody(), s); err != nil {
		t.Fatal(err)
	}
	return s.GetAuth(), s.GetStepUpAuth()
}

// TestOidcLogin (release 0.21, plan 32 §11.1): an IdP with a public client (the secret of a confidential client
// is sealed, never in the list in plain text), the link of the owner to an account, the login with the loopback
// redirect and with the device grant, the step-up (auth_time), and the refusals (an account without a user, a
// wrong state, a second completion).
func TestOidcLogin(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	setupLogin(t, c, "alice")
	idp := oidctest.New("mg-native")
	defer idp.Close()

	op, err := c.PutIdpOp(ctx, IdpSpec{Name: "corp", Issuer: idp.Issuer, InsecureHTTP: true,
		Clients: []IdpClientSpec{{Kind: "browser", ClientID: "mg-native"}, {Kind: "web", ClientID: "mg-web", Secret: "s3cret"}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(op.String(), "s3cret") {
		t.Fatal("the secret is in plain text in the operation")
	}
	if _, err := c.Submit(ctx, Op(op)); err != nil {
		t.Fatalf("PutIdp: %v", err)
	}
	link, err := c.LinkUserIdpOp(ctx, "alice", "corp", "sub-alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(ctx, Op(link)); err != nil {
		t.Fatalf("SetUserIdp: %v", err)
	}
	list, err := c.ListIdps(ctx)
	if err != nil || len(list) != 1 || list[0].GetUsers() != 1 || len(list[0].GetClients()) != 2 ||
		!list[0].GetClients()[1].GetHasSecret() {
		t.Fatalf("ListIdps: %v %v", list, err)
	}
	t.Log(IdpText(list[0]))
	// A new PutIdp without the secret keeps the sealed secret.
	again, err := c.PutIdpOp(ctx, IdpSpec{Name: "corp", Coupling: "session",
		Clients: []IdpClientSpec{{Kind: "browser", ClientID: "mg-native"}, {Kind: "web", ClientID: "mg-web", Auth: "secret"}}})
	if err != nil || again.GetId() != op.GetId() || !again.GetInsecureHttp() ||
		string(again.GetClients()[1].GetSealedSecret()) != string(list[0].GetClients()[1].GetSealedSecret()) {
		t.Fatalf("PutIdpOp again: %v %v", again, err)
	}
	if who, err := c.WhoAmI(ctx); err != nil || strings.Join(who.GetIdps(), ",") != "corp" {
		t.Errorf("WhoAmI idps: %v %v", who.GetIdps(), err)
	}

	// The loopback login.
	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	idp.Subject = "nobody"
	err = c.LoginOidc(ctx, OidcOptions{Idp: "corp", Open: browser(t)})
	if connect.CodeOf(err) != connect.CodeUnauthenticated || !strings.Contains(err.Error(), "no active user") {
		t.Fatalf("an account without a user: %v", err)
	}
	idp.Subject = "sub-alice"
	if err := c.LoginOidc(ctx, OidcOptions{Idp: "corp", Open: browser(t)}); err != nil {
		t.Fatalf("loopback login: %v", err)
	}
	if auth, _ := sessionAuth(t, c); strings.Join(auth, ",") != "oidc:corp" {
		t.Errorf("the factors of the session: %v", auth)
	}
	who, err := c.WhoAmI(ctx)
	if err != nil || who.GetLogin() != "alice" {
		t.Fatalf("WhoAmI: %v %v", who, err)
	}
	q := idp.Requests[len(idp.Requests)-1]
	if !strings.HasPrefix(q.Get("redirect_uri"), "http://127.0.0.1:") || q.Get("nonce") == "" || q.Get("max_age") != "" {
		t.Errorf("the authorization request: %v", q)
	}
	// The IdP proof (plan 32 §2.2): the coupling account asks for an offline token; the node keeps it sealed.
	if !strings.Contains(q.Get("scope"), "offline_access") {
		t.Errorf("the scopes: %q", q.Get("scope"))
	}
	if users, err := c.Users(ctx); err != nil || users[0].GetLogin() != "alice" || !users[0].GetIdpRefresh() ||
		users[0].GetIdpSeenAtMs() == 0 || users[0].GetIdpLapse() != "" {
		t.Errorf("the proof of alice: %v %v", users, err)
	}

	// A wrong state, and a second completion of the same login.
	begin, err := c.BeginOidc(ctx, &apiv1.BeginOidcLoginRequest{Idp: "corp", Flow: "loopback", Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CompleteOidc(ctx, &apiv1.CompleteOidcLoginRequest{Challenge: begin.GetChallenge(), State: "x", Code: "y"}); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("a wrong state: %v", err)
	}
	if _, err := c.BeginOidc(ctx, &apiv1.BeginOidcLoginRequest{Idp: "other", Flow: "loopback", Port: 1}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("an unknown IdP: %v", err)
	}

	// The step-up: the IdP must ask for the credentials again (auth_time after the begin).
	idp.AuthTime = time.Now().Add(-time.Hour)
	err = c.LoginOidc(ctx, OidcOptions{Idp: "corp", StepUp: true, Open: browser(t)})
	if err == nil || !strings.Contains(err.Error(), "auth_time") {
		t.Fatalf("a step-up with an old auth_time: %v", err)
	}
	idp.AuthTime = time.Time{}
	if err := c.LoginOidc(ctx, OidcOptions{Idp: "corp", StepUp: true, Open: browser(t)}); err != nil {
		t.Fatalf("step-up: %v", err)
	}
	if _, stepUp := sessionAuth(t, c); strings.Join(stepUp, ",") != "oidc:corp" {
		t.Errorf("the step-up factors: %v", stepUp)
	}
	q = idp.Requests[len(idp.Requests)-1]
	if q.Get("max_age") != "0" || q.Get("prompt") != "login" {
		t.Errorf("the step-up request: %v", q)
	}

	// The identity rules: a type error is refused before the change set; a deny rule refuses the login (also when
	// the claim is missing: an error in a deny rule denies).
	if _, err := c.Submit(ctx, Op(&raftv1.SetIdentityRules{Text: "keep corp groups: list(string)\n" +
		"deny corp if 'claims.groups == 1'\n"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("rules with a type error: %v", err)
	}
	if _, err := c.Submit(ctx, Op(&raftv1.SetIdentityRules{Text: "keep corp groups: list(string)\n" +
		"deny corp if '\"blocked\" in claims.groups'\nenroll corp mode approval\n"})); err != nil {
		t.Fatalf("rules: %v", err)
	}
	if text, err := c.IdentityRules(ctx); err != nil || !strings.Contains(text, "blocked") {
		t.Errorf("IdentityRules: %q %v", text, err)
	}
	idp.Claims = map[string]any{"groups": []string{"blocked"}}
	if err := c.LoginOidc(ctx, OidcOptions{Idp: "corp", Open: browser(t)}); err == nil || !strings.Contains(err.Error(), "deny") {
		t.Fatalf("a denied user: %v", err)
	}
	idp.Claims = nil
	if err := c.LoginOidc(ctx, OidcOptions{Idp: "corp", Open: browser(t)}); err == nil || !strings.Contains(err.Error(), "deny") {
		t.Fatalf("without the claim of the deny rule: %v", err)
	}
	idp.Claims = map[string]any{"groups": []string{"eng"}}

	// The device grant (the browser client has both flows).
	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	err = c.LoginOidc(ctx, OidcOptions{Idp: "corp", Device: true, Show: func(code, uri, _ string) {
		t.Logf("device grant: %s at %s", code, uri)
		go func() {
			time.Sleep(1500 * time.Millisecond) // one poll is pending
			idp.Approve(code)
		}()
	}})
	if err != nil {
		t.Fatalf("device grant: %v", err)
	}
	if who, err := c.WhoAmI(ctx); err != nil || who.GetLogin() != "alice" {
		t.Fatalf("WhoAmI after the device grant: %v %v", who, err)
	}
}

// TestOidcEnroll (release 0.21, plan 32 §5.3): a descriptor without a token; the enrollment with the loopback flow
// makes the user at the first login (the login from the claim, the groups of the rules) and an active device; a
// second device with the device grant belongs to the same user; a denied user and a network without an enroll
// rule enroll nothing.
func TestOidcEnroll(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	setupLogin(t, c, "alice")
	idp := oidctest.New("mg-native")
	defer idp.Close()
	op, err := c.PutIdpOp(ctx, IdpSpec{Name: "corp", Issuer: idp.Issuer, InsecureHTTP: true,
		Clients: []IdpClientSpec{{Kind: "browser", ClientID: "mg-native"}}})
	if err != nil {
		t.Fatal(err)
	}
	gid, _ := c.NewID(ids.Group)
	if _, err := c.Submit(ctx, Op(op), Op(&raftv1.CreateGroup{Id: gid, Name: "developers"})); err != nil {
		t.Fatal(err)
	}
	desc, err := c.IdpDescriptor(ctx, "corp", 0)
	if err != nil {
		t.Fatal(err)
	}
	join := func(name string, flow oidcflow.Options) (*apiv1.EnrollResponse, error) {
		a := agent.New(agent.Options{Dir: t.TempDir(), NebulaSocket: "/nonexistent", Log: quiet})
		return a.JoinWith(ctx, desc, name, "linux", func(c agent.Confirmation) bool { return c.Idp == "corp" },
			&agent.OidcJoin{Flow: flow})
	}
	idp.Subject, idp.Claims = "sub-dave", map[string]any{"preferred_username": "Dave.Smith@example.org", "groups": []string{"eng"}}
	if _, err := join("dave-laptop", oidcflow.Options{Open: browser(t)}); err == nil || !strings.Contains(err.Error(), "no identity rules") {
		t.Fatalf("without identity rules: %v", err)
	}
	if _, err := c.Submit(ctx, Op(&raftv1.SetIdentityRules{Text: "keep corp groups: list(string)\n" +
		"deny corp if '\"blocked\" in claims.groups'\n" +
		"grant corp if '\"eng\" in claims.groups' give group:developers\n" +
		"enroll corp mode auto\n"})); err != nil {
		t.Fatal(err)
	}
	r, err := join("dave-laptop", oidcflow.Options{Open: browser(t)})
	if err != nil || r.GetState() != apiv1.DeviceState_DEVICE_STATE_ACTIVE || r.GetCerts().GetOperationalCert() == nil {
		t.Fatalf("the enrollment: %v %v", r, err)
	}
	users, err := c.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var dave *apiv1.User
	for _, u := range users {
		if u.GetLogin() == "dave-smith" {
			dave = u
		}
	}
	if dave == nil || dave.GetIdp() != "corp" || dave.GetIdpKey() != "sub-dave" || dave.GetState() != "active" {
		t.Fatalf("the new user: %v", users)
	}
	groups, err := c.Groups(ctx)
	if err != nil || len(groups) == 0 || !strings.Contains(strings.Join(groups[0].GetUsers(), ","), "dave-smith") {
		t.Errorf("the groups of the rules: %v %v", groups, err)
	}
	// A second device of the account, with the device grant: the same user.
	r, err = join("dave-phone", oidcflow.Options{Device: true, Show: func(code, _, _ string) {
		go func() {
			time.Sleep(1500 * time.Millisecond)
			idp.Approve(code)
		}()
	}})
	if err != nil || r.GetState() != apiv1.DeviceState_DEVICE_STATE_ACTIVE {
		t.Fatalf("the second device: %v %v", r, err)
	}
	if after, _ := c.Users(ctx); len(after) != len(users) {
		t.Errorf("a second user: %d, want %d", len(after), len(users))
	}
	// A denied user.
	idp.Subject, idp.Claims = "sub-eve", map[string]any{"groups": []string{"blocked"}}
	if _, err := join("eve-laptop", oidcflow.Options{Open: browser(t)}); err == nil || !strings.Contains(err.Error(), "deny") {
		t.Fatalf("a denied user: %v", err)
	}
}
