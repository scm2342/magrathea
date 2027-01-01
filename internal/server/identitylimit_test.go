package server

import (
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
