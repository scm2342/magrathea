package admin

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/localcred"
	"github.com/scm2342/magrathea/internal/oidctest"
)

// TestLocalCredentialsRefused (release 0.36, plan 32 §2.11, questions 349 to 351): a new network refuses the local
// credentials of the users of an IdP. alice set up a password and TOTP as a local user; with an IdP account, the
// credential nodes refuse her login and step-up with them and a new password (the error names the IdP); the login
// with the IdP works; WhoAmI and ListIdps show the state; alice removes her password and TOTP herself.
func TestLocalCredentialsRefused(t *testing.T) {
	c := owner(t)
	ctx := context.Background()
	setupLogin(t, c, "alice")
	if who, err := c.WhoAmI(ctx); err != nil || who.GetLocalCredentials() != localcred.Refused || who.GetIdpAccount() != "" ||
		!who.GetHasLocalCredentials() {
		t.Fatalf("a new network, a local user: %v %v", who, err)
	}
	idp := oidctest.New("mg-native")
	defer idp.Close()
	op, err := c.PutIdpOp(ctx, IdpSpec{Name: "corp", Issuer: idp.Issuer, InsecureHTTP: true,
		Clients: []IdpClientSpec{{Kind: "browser", ClientID: "mg-native"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(ctx, Op(op)); err != nil {
		t.Fatalf("the IdP: %v", err)
	}
	link, err := c.LinkUserIdpOp(ctx, "alice", "corp", "sub-alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(ctx, Op(link)); err != nil {
		t.Fatalf("the account: %v", err)
	}
	who, err := c.WhoAmI(ctx)
	if err != nil || who.GetIdpAccount() != "corp" || !who.GetHasLocalCredentials() {
		t.Fatalf("WhoAmI of a user of an IdP: %v %v", who, err)
	}
	if l, err := c.ListIdpsFull(ctx); err != nil || l.GetOidcLocalCredentials() != localcred.Refused ||
		l.GetIdpUsersWithLocalCredentials() != 1 {
		t.Fatalf("ListIdps: %v %v", l, err)
	}
	refused := func(what string, err error) {
		t.Helper()
		if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "log in with corp") {
			t.Errorf("%s: %v", what, err)
		}
	}
	refused("the step-up with the password", c.StepUp(ctx, "a long password for alice", freshCode(t, c)))
	_, err = c.SetCredentials(ctx, Credentials{Password: "another long password"})
	refused("a new password", err)
	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	refused("the login with the password", c.Login(ctx, "alice", "a long password for alice", freshCode(t, c), ""))
	// S-134 (SR-2026-12-05): a wrong password gives the error of a wrong login (a failure of the limits), not the
	// name of the IdP: the answer does not show which logins belong to users of an IdP.
	if err := c.Login(ctx, "alice", "a wrong password", "000000", ""); connect.CodeOf(err) != connect.CodeUnauthenticated ||
		strings.Contains(err.Error(), "corp") {
		t.Errorf("a wrong password of a user of an IdP: %v", err)
	}

	idp.Subject = "sub-alice"
	if err := c.LoginOidc(ctx, OidcOptions{Idp: "corp", Open: browser(t)}); err != nil {
		t.Fatalf("the login with the IdP: %v", err)
	}
	user, err := c.UserID(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(ctx, Op(&raftv1.RemoveLocalCredentials{UserId: user})); err != nil {
		t.Fatalf("alice removes her password and TOTP: %v", err)
	}
	if who, err := c.WhoAmI(ctx); err != nil || who.GetHasLocalCredentials() {
		t.Errorf("after the removal: %v %v", who, err)
	}
}

// TestRemoveOwnLocalCredentials (S-141, SR-2026-12-05): a user without a role removes the own password and TOTP: the
// own login needs no list of the users (that needs a role).
func TestRemoveOwnLocalCredentials(t *testing.T) {
	alice := owner(t)
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	idp := oidctest.New("mg-native")
	defer idp.Close()
	op, err := alice.PutIdpOp(ctx, IdpSpec{Name: "corp", Issuer: idp.Issuer, InsecureHTTP: true,
		Clients: []IdpClientSpec{{Kind: "browser", ClientID: "mg-native"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, Op(op), Op(&raftv1.SetOidcLocalCredentials{Mode: localcred.Permitted})); err != nil {
		t.Fatal(err)
	}
	bob, _ := invite(t, alice, "bob")
	link, err := alice.LinkUserIdpOp(ctx, "bob", "corp", "sub-bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, Op(link)); err != nil {
		t.Fatal(err)
	}
	rm, err := bob.RemoveLocalCredentialsOp(ctx, "bob")
	if err != nil {
		t.Fatalf("the operation for the own login: %v", err)
	}
	if _, err := bob.Submit(ctx, Op(rm)); err != nil {
		t.Fatalf("bob removes his password and TOTP: %v", err)
	}
	if who, err := bob.WhoAmI(ctx); err != nil || who.GetHasLocalCredentials() {
		t.Errorf("after the removal: %v %v", who, err)
	}
}
