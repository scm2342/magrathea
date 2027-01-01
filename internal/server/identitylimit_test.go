package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/telemetry"
)

// TestIdentityLimitMetrics (ADR-0104 item 9): the metrics of the identity of the caller: the callers of each service
// identity with the option, the limit, and the identities that wait with their reason.
func TestIdentityLimitMetrics(t *testing.T) {
	e, _, web, _, identity := identityLimitEnv(t)
	var name string
	if err := e.state.QueryRow(`SELECT name FROM service_identities WHERE id = ?`, identity).Scan(&name); err != nil {
		t.Fatal(err)
	}
	labels := fmt.Sprintf(`id=%q,kind="service",name=%q`, identity, name)
	metrics := func(want, notWant []string) {
		t.Helper()
		text, err := telemetry.Text(e.reg)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(text, w+"\n") {
				t.Errorf("metrics: no %q", w)
			}
		}
		for _, w := range notWant {
			if strings.Contains(text, w) {
				t.Errorf("metrics: %q", w)
			}
		}
	}
	metrics([]string{`magrathea_identity_callers{` + labels + `} 1`, `magrathea_identity_callers_max 2000`},
		[]string{`magrathea_identity_waiting{`})
	defer func(m int) { fsm.MaxIdentityCallers = m }(fsm.MaxIdentityCallers)
	fsm.MaxIdentityCallers = 0
	dropConfigCache(e)
	metrics([]string{`magrathea_identity_callers{` + labels + `} 1`, `magrathea_identity_callers_max 0`,
		`magrathea_identity_waiting{` + labels + `,reason="limit"} 1`}, nil)
	fsm.MaxIdentityCallers = 2000
	setHostFeatures(t, e, web.id, devfeature.ServiceProxy) // no capability: waits, not counted
	metrics([]string{`magrathea_identity_waiting{` + labels + `,reason="capability"} 1`},
		[]string{`magrathea_identity_callers{`})
}

// TestIdentityLimitEvent (ADR-0104 item 9): the leader records alert.identity_limit when an identity of the caller
// starts to wait for the limit: not again while it waits, again after it was active, and again after a change of the
// leader. A node that is not the leader records nothing.
func TestIdentityLimitEvent(t *testing.T) {
	e, _, _, _, identity := identityLimitEnv(t)
	ctx := context.Background()
	if _, err := e.state.Exec(`INSERT INTO webhooks (network_id, url, events, sealed_secret, set_ms, sealed_url)
		SELECT id, 'https://hooks.example.com', '', x'04', 1, x'05' FROM networks`); err != nil {
		t.Fatal(err)
	}
	step := func(leader bool, want int) {
		t.Helper()
		if err := e.srv.IdentityLimitStep(ctx, leader); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := e.state.QueryRow(`SELECT count(*) FROM webhook_events WHERE kind = ? AND objects LIKE ?`,
			fsm.EventIdentityLimit, `%"type":"service_identity","id":"`+identity+`"%`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("events alert.identity_limit: %d, want %d", n, want)
		}
	}
	forget := func() { // RecordAlert sends one kind and object at most once an hour
		e.srv.webhook.mu.Lock()
		e.srv.webhook.alerts = nil
		e.srv.webhook.mu.Unlock()
	}
	limit := func(m int) {
		fsm.MaxIdentityCallers = m
		dropConfigCache(e)
	}
	defer func(m int) { fsm.MaxIdentityCallers = m }(fsm.MaxIdentityCallers)
	step(true, 0) // active
	limit(0)
	step(false, 0) // not the leader
	step(true, 1)
	forget()
	step(true, 1) // it still waits: no new event
	limit(2000)
	step(true, 1)
	limit(0)
	step(true, 2) // active, then waits again
	forget()
	step(false, 2)
	step(true, 3) // a new leader
}

// identityLimitEnv is serviceEnv with the option identity and the capability of the host: the service identity is
// active with one caller (the laptop).
func identityLimitEnv(t *testing.T) (*env, *agent, *agent, string, string) {
	t.Helper()
	e, laptop, web, svc := serviceEnv(t)
	var share string
	if err := e.state.QueryRow(`SELECT id FROM groups WHERE name = 'share-git'`).Scan(&share); err != nil {
		t.Fatal(err)
	}
	if res := e.changeSet(laptop, op(&raftv1.PutService{Id: svc, Name: "gitlab", HostIds: []string{web.id},
		Ports: []uint32{443}, Groups: []string{share}, ZoneNames: []string{"git"}, Identity: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	setHostFeatures(t, e, web.id, devfeature.ServiceProxy, devfeature.ServiceIdentity)
	var identity string
	if err := e.state.QueryRow(`SELECT id FROM service_identities WHERE service_id = ?`, svc).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	return e, laptop, web, svc, identity
}

// setHostFeatures sets the reported features of a host, and drops the cache of the configuration (a report changes
// the state without a change set here).
func setHostFeatures(t *testing.T, e *env, host string, f ...string) {
	t.Helper()
	if _, err := e.state.Exec(`UPDATE device_postures SET features = ? WHERE device_id = ?`, strings.Join(f, "\n"),
		host); err != nil {
		t.Fatal(err)
	}
	dropConfigCache(e)
}

func dropConfigCache(e *env) {
	e.srv.cacheMu.Lock()
	e.srv.cache = nil
	e.srv.cacheMu.Unlock()
}
