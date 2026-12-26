package server

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// lastRequest returns the parameters of the last authorization or device request at the fake IdP.
func (e *oidcEnv) lastRequest(t *testing.T) url.Values {
	t.Helper()
	if len(e.ip.Requests) == 0 {
		t.Fatal("no request at the IdP")
	}
	return e.ip.Requests[len(e.ip.Requests)-1]
}

// TestAccessIdpParameters (plan 68 §4.3, questions 594 and 600, SEC-03, SEC-04): with a short limit the login through
// an IdP asks for a fresh authentication: the flow loopback sends max_age = 1/2 of the limit, the flows web and
// device also prompt=login; a frontend can ask for prompt=login (USE-11). Without a short limit: no parameter.
func TestAccessIdpParameters(t *testing.T) {
	e := newOidcEnv(t)
	ctx := context.Background()
	if _, err := e.auth.BeginOidcLogin(ctx, connect.NewRequest(&apiv1.BeginOidcLoginRequest{Idp: "corp",
		Flow: "device"})); err != nil {
		t.Fatal(err)
	}
	if q := e.lastRequest(t); q.Has("max_age") || q.Has("prompt") {
		t.Errorf("a long limit: %v", q)
	}
	shortLimit(t, e.env, 8*time.Hour)
	if _, err := e.auth.BeginOidcLogin(ctx, connect.NewRequest(&apiv1.BeginOidcLoginRequest{Idp: "corp",
		Flow: "device"})); err != nil {
		t.Fatal(err)
	}
	if q := e.lastRequest(t); q.Get("max_age") != "14400" || q.Get("prompt") != "login" {
		t.Errorf("the flow device with a short limit: %v", q)
	}
	for _, prompt := range []bool{false, true} {
		b, err := e.auth.BeginOidcLogin(ctx, connect.NewRequest(&apiv1.BeginOidcLoginRequest{Idp: "corp",
			Flow: "loopback", Port: 4711, PromptLogin: prompt}))
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(b.Msg.GetAuthorizationUrl())
		if err != nil {
			t.Fatal(err)
		}
		if q := u.Query(); q.Get("max_age") != "14400" || q.Has("prompt") != prompt {
			t.Errorf("the flow loopback (prompt_login %v): %v", prompt, q)
		}
	}
}

// TestAccessIdpAuthTime (plan 68 §4.3, question 600, SEC-15): an auth_time older than the parameters of the flow, or no
// auth_time, gives a login without a confirmation (failed: auth-time); the node keeps whether the IdP sent auth_time.
func TestAccessIdpAuthTime(t *testing.T) {
	e := newOidcEnv(t)
	shortLimit(t, e.env, 8*time.Hour)
	device := e.danaDevice(t)
	if _, err := e.state.Exec(`UPDATE devices SET confirmed_ms = 1, login_confirmed_ms = 1 WHERE id = ?`,
		device); err != nil {
		t.Fatal(err)
	}
	authTime := func() any {
		t.Helper()
		var v any
		if err := e.state.QueryRow(`SELECT auth_time_ms FROM idp_proofs WHERE user_id = ?`, e.user).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		name   string
		at     time.Time
		claims map[string]any
	}{{"an old auth_time", time.Now().Add(-time.Hour), nil}, {"no auth_time", time.Time{}, map[string]any{"auth_time": nil}}} {
		e.ip.AuthTime, e.ip.Claims = c.at, c.claims
		r, err := e.oidcLogin(t)
		if err != nil || r.GetSession() == nil {
			t.Fatalf("%s: the login: %v", c.name, err)
		}
		if cf := r.GetConfirmation(); cf.GetResult() != "failed" || cf.GetReason() != "auth-time" {
			t.Errorf("%s: the confirmation %v", c.name, cf)
		}
	}
	if v := authTime(); fmt.Sprint(v) != "0" {
		t.Errorf("the record of a login without auth_time: %v", v)
	}
	e.ip.AuthTime, e.ip.Claims = time.Time{}, nil
	if r, err := e.oidcLogin(t); err != nil || r.GetConfirmation().GetResult() != "confirmed" {
		t.Fatalf("a fresh login: %v %v", r.GetConfirmation(), err)
	}
	if v, ok := authTime().(int64); !ok || v <= 0 {
		t.Errorf("the record of a login with auth_time: %v", v)
	}
}

// TestAccessOidcEnroll (plan 68 §4.3, SEC-01): the enrollment through an IdP of a user with a short limit asks for a
// fresh authentication, refuses an old auth_time with a text that starts the flow again, and the network access of
// the new device starts at auth_time.
func TestAccessOidcEnroll(t *testing.T) {
	e := newOidcEnv(t)
	ctx := context.Background()
	shortLimit(t, e.env, 8*time.Hour)
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = idle_start_ms - ?`, time.Hour.Milliseconds()); err != nil {
		t.Fatal(err)
	}
	ec := e.enrollClient()
	enroll := func(name string, auth time.Time) (*apiv1.CompleteOidcEnrollResponse, error) {
		t.Helper()
		req, _, _ := e.enrollRequest("", name, func(b *apiv1.EnrollBody) { b.TokenHash, b.Idp = nil, "corp" })
		begin, err := ec.BeginOidcEnroll(ctx, connect.NewRequest(&apiv1.BeginOidcEnrollRequest{Body: req.GetBody(),
			Flow: "device"}))
		if err != nil {
			t.Fatal(err)
		}
		if q := e.lastRequest(t); q.Get("max_age") != "14400" || q.Get("prompt") != "login" {
			t.Errorf("the begin of the enrollment: %v", q)
		}
		e.ip.Subject, e.ip.AuthTime = "sub-dana", auth
		e.ip.Approve(begin.Msg.GetBegin().GetUserCode())
		r, err := ec.CompleteOidcEnroll(ctx, connect.NewRequest(&apiv1.CompleteOidcEnrollRequest{
			Challenge: begin.Msg.GetBegin().GetChallenge(), Body: req.GetBody()}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	if _, err := enroll("dana-old", time.Now().Add(-time.Hour)); connect.CodeOf(err) != connect.CodeFailedPrecondition ||
		!strings.Contains(fmt.Sprint(err), "auth_time") || !strings.Contains(fmt.Sprint(err), "magrathea join") {
		t.Fatalf("an enrollment with an old auth_time: %v", err)
	}
	auth := time.Now().Add(-3 * time.Second).Truncate(time.Second)
	r, err := enroll("dana-new", auth)
	if err != nil {
		t.Fatal(err)
	}
	d, err := statemodel.DeviceIdle(ctx, e.state, r.GetEnrollment().GetDeviceId())
	if err != nil || d.ConfirmDueMs != auth.Add(8*time.Hour).UnixMilli() {
		t.Errorf("the network access of the new device: %+v %v, want from auth_time %v", d, err, auth)
	}
}
