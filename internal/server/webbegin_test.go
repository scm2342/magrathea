package server

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
)

// TestEdgeCallbackNeedsBegin (S-11, M-1 of the second assessment of 2026-12-01): a callback of the edge without a
// begun web login writes nothing; a begun login gets its code; the begun web logins have a limit.
func TestEdgeCallbackNeedsBegin(t *testing.T) {
	e := newOidcEnv(t)
	ctx := context.Background()
	if res := e.changeSet(e.owner, op(&raftv1.SetEdgeAttachment{PublicUrl: "https://join.example.org/n/home",
		RelayUrl: "https://edge.internal:8443", Spki: make([]byte, 32)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	rows := func() int {
		t.Helper()
		var n int
		if err := e.state.QueryRow(`SELECT count(*) FROM oidc_web_codes`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	callback := func(state string) uint32 {
		t.Helper()
		return e.srv.edgeCallback(ctx, &edgev1.RelayRequest{Kind: "oidc-callback", Method: http.MethodGet,
			Query: url.Values{"state": {state}, "code": {"code-1"}}.Encode()}).GetStatus()
	}
	if st := callback("a-state-that-no-node-began"); st != http.StatusBadRequest {
		t.Errorf("a callback without a begun login: %d", st)
	}
	if n := rows(); n != 0 {
		t.Errorf("a callback without a begun login wrote %d rows", n)
	}

	// A begun web login: its callback records the code.
	begin, err := e.auth.BeginOidcLogin(ctx, connect.NewRequest(&apiv1.BeginOidcLoginRequest{Idp: "corp", Flow: "web"}))
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(begin.Msg.GetAuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	if n := rows(); n != 1 {
		t.Fatalf("the begun login: %d rows", n)
	}
	if st := callback(u.Query().Get("state")); st != http.StatusOK {
		t.Errorf("the callback of a begun login: %d", st)
	}
	if st := callback(u.Query().Get("state")); st == http.StatusOK {
		t.Errorf("a second callback: %d", st)
	}

	// The limit of the begun web logins.
	for i := range fsm.MaxWebCodes {
		h := make([]byte, 32)
		h[0], h[1] = byte(i>>8), byte(i)
		h[31] = 0xee
		if _, err := e.state.Exec(`INSERT INTO oidc_web_codes VALUES (?, (SELECT id FROM idps), X'', ?)`, h,
			time.Now().Add(time.Hour).UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.auth.BeginOidcLogin(ctx, connect.NewRequest(&apiv1.BeginOidcLoginRequest{Idp: "corp", Flow: "web"})); err == nil {
		t.Error("a begun web login above the limit")
	}
}
