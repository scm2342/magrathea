package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/telemetry"
)

// oidcLogin is an OIDC login of dana with the device grant through the API; it returns the answer.
func (e *oidcEnv) oidcLogin(t *testing.T) (*apiv1.CompleteOidcLoginResponse, error) {
	t.Helper()
	ctx := context.Background()
	begin, err := e.auth.BeginOidcLogin(ctx, connect.NewRequest(&apiv1.BeginOidcLoginRequest{Idp: "corp", Flow: "device"}))
	if err != nil {
		return nil, err
	}
	e.ip.Approve(begin.Msg.GetUserCode())
	resp, err := e.auth.CompleteOidcLogin(ctx, connect.NewRequest(&apiv1.CompleteOidcLoginRequest{
		Challenge: begin.Msg.GetChallenge()}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// danaDevice returns the device of dana.
func (e *oidcEnv) danaDevice(t *testing.T) string {
	t.Helper()
	var id string
	if err := e.state.QueryRow(`SELECT id FROM devices WHERE owner_user_id = ?`, e.user).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// shortLimit gives the user devices of the network the confirmation limit (plan 68: a short limit).
func shortLimit(t *testing.T, e *env, limit time.Duration) {
	t.Helper()
	if _, err := e.state.Exec(`UPDATE networks SET confirm_user_ms = ?`, limit.Milliseconds()); err != nil {
		t.Fatal(err)
	}
}

// TestAccessConfirmation (plan 68 §4.3, questions 599 and 601, CON-08, USE-06, SEC-07): the login answer has the
// result of the confirmation of the device: confirmed with the new due time (the network access of an IdP login
// starts at auth_time), not-necessary within limit/8 (at most 1 hour), failed with no-quorum without quorum (and a
// metric counts it).
func TestAccessConfirmation(t *testing.T) {
	e := newOidcEnv(t)
	shortLimit(t, e.env, 8*time.Hour)
	device := e.danaDevice(t)
	// The device and the limits are older than the login (else the network access starts at the creation).
	if _, err := e.state.Exec(`UPDATE devices SET created_ms = created_ms - ? WHERE id = ?`, time.Hour.Milliseconds(),
		device); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = idle_start_ms - ?`, time.Hour.Milliseconds()); err != nil {
		t.Fatal(err)
	}
	auth := time.Now().Add(-3 * time.Second).Truncate(time.Second)
	e.ip.AuthTime = auth
	r, err := e.oidcLogin(t)
	if err != nil {
		t.Fatal(err)
	}
	c := r.GetConfirmation()
	if c.GetResult() != "confirmed" || c.GetConfirmLimitMs() != (8*time.Hour).Milliseconds() ||
		c.GetConfirmDueMs() != auth.Add(8*time.Hour).UnixMilli() {
		t.Fatalf("the first login: %v, want confirmed until %v", c, auth.Add(8*time.Hour))
	}
	// Again at once: the network access started less than 1 hour (8 hours / 8) ago.
	e.ip.AuthTime = time.Time{}
	if r, err = e.oidcLogin(t); err != nil || r.GetConfirmation().GetResult() != "not-necessary" ||
		r.GetConfirmation().GetConfirmDueMs() != c.GetConfirmDueMs() {
		t.Fatalf("the second login: %v %v", r.GetConfirmation(), err)
	}
	// 2 hours later: confirmed again (with a limit of 16 hours, 2 hours is the limit/8).
	shortLimit(t, e.env, 16*time.Hour)
	if _, err := e.state.Exec(`UPDATE devices SET confirmed_ms = confirmed_ms - ? WHERE id = ?`,
		(2*time.Hour + time.Second).Milliseconds(), device); err != nil {
		t.Fatal(err)
	}
	if r, err = e.oidcLogin(t); err != nil || r.GetConfirmation().GetResult() != "confirmed" {
		t.Fatalf("the login 2 hours later: %v %v", r.GetConfirmation(), err)
	}
	// Without quorum: the login works (dana is active), the confirmation fails with the reason.
	if _, err := e.state.Exec(`UPDATE devices SET confirmed_ms = confirmed_ms - ? WHERE id = ?`,
		(3 * time.Hour).Milliseconds(), device); err != nil {
		t.Fatal(err)
	}
	real := e.srv.cfg.Raft
	e.srv.cfg.Raft = noQuorum{real}
	r, err = e.oidcLogin(t)
	e.srv.cfg.Raft = real
	if err != nil || r.GetSession() == nil || r.GetConfirmation().GetResult() != "failed" ||
		r.GetConfirmation().GetReason() != "no-quorum" {
		t.Fatalf("the login without quorum: %v %v", r.GetConfirmation(), err)
	}
	if text, err := telemetry.Text(e.reg); err != nil ||
		!strings.Contains(text, `magrathea_device_confirmations_total{reason="no-quorum",result="failed"} 1`) {
		t.Errorf("the metric of the failed confirmations: %v\n%s", err, text)
	}
}
