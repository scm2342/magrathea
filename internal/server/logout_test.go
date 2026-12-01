package server

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"testing"

	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// auditActions returns the actions of the local audit events, in their order.
func (e *env) auditActions() []string {
	e.t.Helper()
	rows, err := e.local.Query(`SELECT payload FROM local_audit_events ORDER BY time_ms, id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			e.t.Fatal(err)
		}
		ev := &raftv1.AuditEvent{}
		if err := proto.Unmarshal(b, ev); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, ev.GetAction())
	}
	return out
}

// TestBackchannelLogoutSubject (S-05, finding 4 of the assessment of 2026-12-01): with the key claim oid, the logout
// token names the account by sub: the node finds the user by the sub of its logins; the sessions end, also in the
// state machine; a replay is refused; a token without a user is an audit event; the effect devices lapses the user.
func TestBackchannelLogoutSubject(t *testing.T) {
	e := newOidcEnvKey(t, "oid")
	ctx := context.Background()
	var key string
	if err := e.state.QueryRow(`SELECT idp_key FROM users WHERE id = ?`, e.user).Scan(&key); err != nil || key != "oid-dana" {
		t.Fatalf("the key of dana: %q %v", key, err)
	}
	session, err := e.login(nil)
	if err != nil {
		t.Fatal(err)
	}
	logout := func(sub, jti string) uint32 {
		t.Helper()
		lt, err := e.ip.LogoutToken(sub, jti)
		if err != nil {
			t.Fatal(err)
		}
		a := e.srv.edgeLogout(ctx, &edgev1.RelayRequest{Kind: "backchannel-logout", Method: http.MethodPost,
			ContentType: "application/x-www-form-urlencoded", Body: []byte(url.Values{"logout_token": {lt}}.Encode())})
		return a.GetStatus()
	}
	if st := logout("sub-dana", "jti-1"); st != http.StatusOK {
		t.Fatalf("logout: %d", st)
	}
	if e.sessionValid(session) {
		t.Error("the session is valid after the logout")
	}
	var after int64
	if err := e.state.QueryRow(`SELECT sessions_after_ms FROM users WHERE id = ?`, e.user).Scan(&after); err != nil || after == 0 {
		t.Errorf("sessions_after_ms: %d %v", after, err)
	}
	if st := logout("sub-dana", "jti-1"); st != http.StatusBadRequest {
		t.Errorf("a replay: %d", st)
	}
	if st := logout("sub-nobody", "jti-2"); st != http.StatusOK {
		t.Errorf("a token without a user: %d", st)
	}
	if acts := e.auditActions(); !slices.Contains(acts, auditLogout) || !slices.Contains(acts, auditLogoutUnmatched) {
		t.Errorf("the audit events: %v", acts)
	}

	// The effect devices: the user lapses (the reason logout); the next login resumes.
	if res := e.changeSet(e.owner, op(&raftv1.PutIdp{Id: e.idp, Name: "corp", Issuer: e.ip.Issuer, InsecureHttp: true,
		KeyClaim: "oid", LoginClaim: "preferred_username", Coupling: "account", Clients: []*raftv1.IdpClient{{Kind: "browser",
			ClientId: "mg", Auth: "none"}, {Kind: "web", ClientId: "mg-web", Auth: "none"}},
		Settings: &raftv1.IdpSettings{LogoutEffect: "devices"}})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if st := logout("sub-dana", "jti-3"); st != http.StatusOK {
		t.Fatalf("logout: %d", st)
	}
	var lapse string
	if err := e.state.QueryRow(`SELECT coalesce(lapse_reason, '') FROM idp_proofs WHERE user_id = ?`, e.user).Scan(&lapse); err != nil ||
		lapse != "logout" {
		t.Errorf("the lapse: %q %v", lapse, err)
	}
	if _, err := e.login(nil); err != nil {
		t.Errorf("a login after the logout: %v", err)
	}
}
