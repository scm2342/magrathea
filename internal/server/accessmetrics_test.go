package server

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/telemetry"
)

// TestAccessMetrics (S-552, SR-2026-12-26): with a short limit, the fleet metric of the alert MagratheaFleetValidityLow
// leaves out a device whose certificate ends at the end of its network access, and a renewal that the limits refuse
// has the result label "limit" (the alert MagratheaRenewalFailures excludes it), not failed_precondition.
func TestAccessMetrics(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.srv.cfg.Now = func() time.Time { return now }
	// The limit before the enrollment: each certificate of the device ends at the end of its network access.
	shortLimit(t, e, 8*time.Hour)
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = ?`, now.Add(-time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.ReplicateIssueLogOnce(ctx); err != nil { // the issued certificates into the state
		t.Fatal(err)
	}
	ratio := regexp.MustCompile(`(?m)^magrathea_fleet_min_validity_budget_ratio (\S+)$`)
	text, err := telemetry.Text(e.reg)
	if err != nil {
		t.Fatal(err)
	}
	if m := ratio.FindStringSubmatch(text); m != nil {
		if v, _ := strconv.ParseFloat(m[1], 64); v < 0.5 {
			t.Errorf("the fleet ratio with a capped certificate: %v", v)
		}
	}
	// After the end of the network access: the refusal has its own label.
	after := now.Add(9 * time.Hour)
	e.srv.cfg.Now = func() time.Time { return after }
	if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); connect.CodeOf(err) !=
		connect.CodeFailedPrecondition {
		t.Fatalf("the renewal after the end: %v", err)
	}
	if text, err = telemetry.Text(e.reg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `magrathea_renewals_total{result="limit"} 1`) ||
		strings.Contains(text, `magrathea_renewals_total{result="failed_precondition"}`) {
		t.Errorf("the renewal result of a refusal by the limits:\n%s", grepLines(text, "magrathea_renewals_total"))
	}
	if m := ratio.FindStringSubmatch(text); m != nil {
		if v, _ := strconv.ParseFloat(m[1], 64); v < 0.5 {
			t.Errorf("the fleet ratio after the end of the network access: %v", v)
		}
	}
}

func grepLines(text, part string) string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, part) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// TestAccessRefusalRateLimit (S-554, SR-2026-12-26): a refusal by the limits gives its token of the rate limit back
// only a few times (a separate small bucket); a device that asks in a loop after the end of its network access
// reaches the rate limit.
func TestAccessRefusalRateLimit(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	now := time.Now()
	due := dueIn(t, e, laptop.id, now, -time.Hour) // the confirmation was due an hour ago
	e.srv.cfg.Now = func() time.Time { return due.Add(time.Hour) }
	for i := range 100 {
		_, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
		switch connect.CodeOf(err) {
		case connect.CodeFailedPrecondition:
			continue
		case connect.CodeResourceExhausted:
			if i < e.srv.limits.cfg.RenewBurst {
				t.Errorf("the rate limit after %d refusals", i)
			}
			return
		}
		t.Fatalf("renewal %d: %v", i, err)
	}
	t.Error("100 refused renewals without the rate limit")
}

// TestAccessIdleEventOnce (S-565, SR-2026-12-26): with a short limit, the audit event device.idle comes once for each
// network access: at the first refusal (access-ending), not again a day later for the same network access, and again
// for the next network access.
func TestAccessIdleEventOnce(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.srv.cfg.Now = func() time.Time { return now }
	shortLimit(t, e, 8*time.Hour)
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = ?`, now.Add(-time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	events := func() int {
		t.Helper()
		var n int
		if err := e.srv.cfg.Local.QueryRow(`SELECT count(*) FROM local_audit_events
			WHERE instr(payload, CAST('device.idle' AS BLOB)) > 0`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	renewAt := func(at time.Time) {
		t.Helper()
		e.srv.cfg.Now = func() time.Time { return at }
		e.srv.limits.renew.Refund(laptop.id)
		if _, err := laptop.client.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); connect.CodeOf(err) !=
			connect.CodeFailedPrecondition {
			t.Fatalf("the renewal at %v: %v", at, err)
		}
	}
	end := now.Add(8 * time.Hour)
	renewAt(end.Add(-5 * time.Minute)) // access-ending
	renewAt(end.Add(time.Hour))
	renewAt(end.Add(25 * time.Hour)) // the same network access, a day later
	if n := events(); n != 1 {
		t.Errorf("%d events device.idle for one network access", n)
	}
}
