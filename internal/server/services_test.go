package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestServiceZone (plan 61 §3, §6, §7): the identity of a service of an admin is a host of the compiler with the
// groups of the service. A device that the policy admits to a group of the service gets its device name
// <service>.<host> and its names directly in the zone in its zone view; the host itself and any as a destination do
// not. The identity follows its host and the gate: a suspended host, or the gate off, and the names are gone.
func TestServiceZone(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, laptop.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	prf, dev, share := mustID(ids.Profile), mustID(ids.Group), mustID(ids.Group)
	value, _ := NewToken(rand.Reader)
	h := sha256.Sum256([]byte(value))
	if res := e.changeSet(laptop,
		op(&raftv1.CreateGroup{Id: dev, Name: "dev"}), op(&raftv1.CreateGroup{Id: share, Name: "share-git"}),
		op(&raftv1.SetGroupMembers{GroupId: dev, UserIds: []string{user}}),
		op(&raftv1.PutProfile{Id: prf, Name: "web", OutageBudgetMs: 24 * 3600_000, BootstrapLifetimeMs: 90 * 24 * 3600_000,
			ApprovalMode: "auto"}),
		op(&raftv1.CreateToken{Id: mustID(ids.Token), Hash: h[:], Kind: "profile", ProfileId: prf, ApprovalMode: "auto",
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), ProofPubkey: e.proofKey(value)})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	web := e.enroll(value, "web1")
	if _, err := e.state.Exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings,
		posture, features) SELECT ?, network_id, id, 1, 0, x'', ? FROM nodes LIMIT 1`, web.id,
		devfeature.ServiceProxy); err != nil {
		t.Fatal(err)
	}
	svc := mustID(ids.DeviceService)
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceServices{Mode: fsm.ServicesProfiles}),
		op(&raftv1.PutService{Id: svc, Name: "gitlab", HostIds: []string{web.id}, Ports: []uint32{443},
			Groups: []string{share}, ZoneNames: []string{"git"}}),
		op(&raftv1.SetPolicy{Text: "allow from group:dev to group:share-git tcp/443\nallow from any to any icmp\n"}),
	); res.Rejected() {
		t.Fatal(res.Reason)
	}
	names := func(a *agent) string {
		t.Helper()
		snap, err := e.srv.config(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range snap.bundles[a.id].GetDns().GetRecords() {
			if r.GetType() == "A" && (strings.HasPrefix(r.GetName(), "git.") || strings.HasPrefix(r.GetName(), "gitlab.")) {
				out = append(out, r.GetName())
			}
		}
		return strings.Join(out, " ")
	}
	if got, want := names(laptop), "git.home.internal gitlab.web1.home.internal"; got != want {
		t.Errorf("laptop (group dev): %q, want %q", got, want)
	}
	if got := names(web); got != "" {
		t.Errorf("web1 (any to any does not select the service): %q", got)
	}
	// The identity follows its host (R-07), and the gate.
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceState{DeviceId: web.id, State: "suspended"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got := names(laptop); got != "" {
		t.Errorf("laptop, host suspended: %q", got)
	}
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceState{DeviceId: web.id, State: "active"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got := names(laptop); got == "" {
		t.Errorf("laptop, host active again: no names")
	}
	if res := e.changeSet(laptop, op(&raftv1.SetDeviceServices{Mode: fsm.ServicesOff})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if got := names(laptop); got != "" {
		t.Errorf("laptop, gate off: %q", got)
	}
}
