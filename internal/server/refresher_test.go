package server

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/oidctest"
	"golang.org/x/oauth2"
)

// TestRefresher (release 0.21, plan 32 §2.5, §2.6): the refresher takes the lease, refreshes a due token (the IdP
// rotates it), and lapses the user when the IdP refuses the token; a browser login that is too old is a lapse
// max-age.
func TestRefresher(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := credential.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()
	ip := oidctest.New("mg")
	defer ip.Close()
	idp := mustID(ids.Idp)
	if res := e.changeSet(owner, op(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: ip.Issuer, InsecureHttp: true, KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "browser",
			ClientId: "mg", Auth: "none"}}}), op(&raftv1.SetUserIdp{UserId: user, IdpId: idp, IdpKey: "sub-alice"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	row, err := e.srv.loadIdp(ctx, "id", idp)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := e.srv.idpProof(&oidcIdentity{idp: row, refresh: ip.RefreshToken("sub-alice"), client: "browser"}, user)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := nodeCommand(e.srv.signer, e.srv.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, proof)
	if err := e.srv.apply(ctx, entry); err != nil {
		t.Fatal(err)
	}
	step := func() {
		t.Helper()
		e.srv.refresher.mu.Lock()
		e.srv.refresher.last = time.Time{}
		e.srv.refresher.mu.Unlock()
		if err := e.srv.RefreshStep(ctx, true); err != nil {
			t.Fatal(err)
		}
	}
	proofRow := func() (token []byte, accountAt int64, lapse *string) {
		t.Helper()
		if err := e.state.QueryRow(`SELECT refresh_token, account_at_ms, lapse_reason FROM idp_proofs WHERE user_id = ?`, user).
			Scan(&token, &accountAt, &lapse); err != nil {
			t.Fatal(err)
		}
		return
	}
	// Not due: nothing.
	step()
	if ip.Refreshes != 0 {
		t.Fatalf("%d refreshes before the interval", ip.Refreshes)
	}
	// Due: the refresh confirms the account and stores the rotated token.
	old, _, _ := proofRow()
	if _, err := e.state.Exec(`UPDATE idp_proofs SET account_at_ms = 1 WHERE user_id = ?`, user); err != nil {
		t.Fatal(err)
	}
	step()
	tok, at, lapse := proofRow()
	if ip.Refreshes != 1 || string(tok) == string(old) || at < time.Now().Add(-time.Minute).UnixMilli() || lapse != nil {
		t.Fatalf("after the refresh: %d refreshes, account_at %d, lapse %v", ip.Refreshes, at, lapse)
	}
	// A refusal: the lapse refused.
	ip.RefuseRefresh = true
	if _, err := e.state.Exec(`UPDATE idp_proofs SET account_at_ms = 1 WHERE user_id = ?`, user); err != nil {
		t.Fatal(err)
	}
	step()
	if _, _, lapse := proofRow(); lapse == nil || *lapse != "refused" {
		t.Fatalf("after a refusal: %v", lapse)
	}
	var state string
	if err := e.state.QueryRow(`SELECT state FROM devices WHERE id = ?`, owner.id).Scan(&state); err != nil || state != "lapsed" {
		t.Errorf("the device: %s %v", state, err)
	}
	// The browser check: a lapse max-age (after a login cleared the lapse).
	entry, _ = nodeCommand(e.srv.signer, e.srv.cfg.NodeID, raftv1.CommandType_COMMAND_TYPE_RECORD_IDP_LOGIN, proof)
	if err := e.srv.apply(ctx, entry); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE idp_proofs SET seen_at_ms = 1 WHERE user_id = ?`, user); err != nil {
		t.Fatal(err)
	}
	step()
	if _, _, lapse := proofRow(); lapse == nil || *lapse != "max-age" {
		t.Errorf("after the browser age: %v", lapse)
	}
}

// TestClassify: the answers of the token endpoint (plan 32 §2.5).
func TestClassify(t *testing.T) {
	re := func(code string, status int) error {
		return &oauth2.RetrieveError{ErrorCode: code, Response: &http.Response{StatusCode: status}}
	}
	for _, c := range []struct {
		err  error
		want refreshOutcome
	}{
		{re("invalid_grant", 400), refreshRefused},
		{re("invalid_client", 401), refreshFaulty},
		{re("", 403), refreshFaulty},
		{re("", 503), refreshUnreachable},
		{re("", 429), refreshUnreachable},
		{errors.New("dial tcp: i/o timeout"), refreshUnreachable},
	} {
		if got := classify(c.err); got != c.want {
			t.Errorf("%v: %v, want %v", c.err, got, c.want)
		}
	}
}
