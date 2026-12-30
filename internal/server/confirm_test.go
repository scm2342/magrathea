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

// TestAccessLoadAtPeak (plan 68 §6, SEC-09, CON-13): the load of a short limit on one node. At the start of a work day
// each user logs in once: a confirmation is one Raft command. Each network access of 8 hours gives about 13 to 14
// capped renewals: each one is a signature and an entry of the issue log. The test measures both on one node (the
// clock of the test, no network) and logs the result; plan 14 records it. It fails only when an operation takes more
// than 1 s on average: 2000 users in one hour need less than 1.8 s for each confirmation.
// TestConfirmSameMillisecond: two logins of the owner on the device in the same millisecond both confirm it. Before
// the fix, the second command was the same entry as the first, and the state machine refused it as a replay (seen
// in TestAccessLoadAtPeak on FreeBSD, where the loop is fast enough).
func TestConfirmSameMillisecond(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	shortLimit(t, e, 8*time.Hour)
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = ?`, time.Now().Add(-3*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	fixed := time.Now()
	e.srv.cfg.Now = func() time.Time { return fixed }
	for i := range 3 {
		back := fixed.Add(-2 * time.Hour).UnixMilli()
		if _, err := e.state.Exec(`UPDATE devices SET confirmed_ms = ?1, created_ms = min(created_ms, ?1) WHERE id = ?2`,
			back, laptop.id); err != nil {
			t.Fatal(err)
		}
		if c := e.srv.confirmLogin(ctx, user, laptop.id, 0, true); c.GetResult() != "confirmed" {
			t.Fatalf("confirmation %d in the same millisecond: %v", i, c)
		}
	}
}

func TestAccessLoadAtPeak(t *testing.T) {
	if testing.Short() {
		t.Skip("a measurement")
	}
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	shortLimit(t, e, 8*time.Hour)
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = ?`, time.Now().Add(-3*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	e.srv.limits.renew.Burst = 1 << 20 // the test renews one device many times
	const n = 200
	start := time.Now()
	for i := range n {
		// Each login is more than limit/8 (1 hour) after the last confirmation: each one is a Raft command.
		back := time.Now().Add(-2 * time.Hour).UnixMilli()
		if _, err := e.state.Exec(`UPDATE devices SET confirmed_ms = ?1, created_ms = min(created_ms, ?1) WHERE id = ?2`,
			back, laptop.id); err != nil {
			t.Fatal(err)
		}
		if c := e.srv.confirmLogin(ctx, user, laptop.id, 0, true); c.GetResult() != "confirmed" {
			t.Fatalf("confirmation %d: %v", i, c)
		}
	}
	confirm := time.Since(start) / n
	start = time.Now()
	for i := range n {
		r, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
		if err != nil || len(r.Msg.GetCerts().GetOperationalCert()) == 0 {
			t.Fatalf("renewal %d: %v", i, err)
		}
		if end := parseCert(t, r.Msg.GetCerts().GetOperationalCert()).NotAfter(); end.After(time.Now().Add(8 * time.Hour)) {
			t.Fatalf("renewal %d: not capped, the end %v", i, end)
		}
	}
	renew := time.Since(start) / n
	t.Logf("one node: a confirmation %v, a capped renewal %v; the peak of 2000 logins in one hour: %v of %v; "+
		"2000 users × 14 renewals a day: %v", confirm.Round(time.Microsecond), renew.Round(time.Microsecond),
		(2000 * confirm).Round(time.Second), time.Hour, (28000 * renew).Round(time.Second))
	if confirm > time.Second || renew > time.Second {
		t.Errorf("too slow: a confirmation %v, a renewal %v", confirm, renew)
	}
}

// TestAccessIdpLongLimit (S-546, SR-2026-12-26): with a confirmation limit of more than 24 hours, an IdP login
// confirms the device at the time of the login, also with an old auth_time (plan 68 §4.3: the IdP login of a long
// limit stays as before); the old auth_time does not give "confirmed" with a due time in the past.
func TestAccessIdpLongLimit(t *testing.T) {
	e := newOidcEnv(t)
	day := 24 * time.Hour
	shortLimit(t, e.env, 14*day)
	device := e.danaDevice(t)
	now := time.Now()
	if _, err := e.state.Exec(`UPDATE devices SET created_ms = ?1, confirmed_ms = ?2, login_confirmed_ms = ?2
		WHERE id = ?3`, now.Add(-30*day).UnixMilli(), now.Add(-15*day).UnixMilli(), device); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = ?`, now.Add(-30*day).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	e.ip.AuthTime = now.Add(-20 * day)
	r, err := e.oidcLogin(t)
	if err != nil {
		t.Fatal(err)
	}
	if c := r.GetConfirmation(); c.GetResult() != "confirmed" || c.GetConfirmDueMs() < now.Add(14*day).UnixMilli() {
		t.Errorf("a login with an old auth_time: %v, want confirmed until %v", c, now.Add(14*day))
	}
}
