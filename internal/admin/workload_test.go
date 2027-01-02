package admin

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
)

// TestWorkloadClasses (plan 73 §12): an admin puts a class, changes it with keep, makes a token and gets its join text
// (a token of the class, not a join token), suspends the class and removes it.
func TestWorkloadClasses(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	id := func(p string) string {
		v, err := ids.New(p, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	g := &raftv1.CreateGroup{Id: id(ids.Group), Name: "app"}
	prof := &raftv1.PutProfile{Id: id(ids.Profile), Name: "app", OutageBudgetMs: 86400_000, BootstrapLifetimeMs: 600_000,
		ApprovalMode: "auto", GroupIds: []string{g.Id}, StrictOutbound: true}
	if _, err := alice.Submit(ctx, Op(g), Op(prof)); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app"}); err == nil {
		t.Error("a new class without the profile")
	}
	o, err := alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app", Profile: "app", Identity: "on"})
	if err != nil || o.GetMaxInstances() != DefaultWorkloadInstances || !o.GetIdentity() || len(o.GetKeep()) != 0 {
		t.Fatalf("PutWorkloadClassOp: %v %v", o, err)
	}
	if _, err := alice.Submit(ctx, Op(o)); err != nil {
		t.Fatal(err)
	}
	// A change keeps the values that the person did not give.
	ch, err := alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app", MaxInstances: 4})
	if err != nil || ch.GetId() != o.GetId() || strings.Join(ch.GetKeep(), ",") !=
		"token_lifetime_ms,identity,k8s_cluster_id,k8s_namespace,k8s_service_account,k8s_service_account_uid" {
		t.Fatalf("a change: %v %v", ch, err)
	}
	if _, err := alice.Submit(ctx, Op(ch)); err != nil {
		t.Fatal(err)
	}
	w, err := alice.WorkloadClass(ctx, "app")
	if err != nil || w == nil || w.GetClass().GetMaxInstances() != 4 || !w.GetClass().GetIdentity() || w.GetProfile() != "app" ||
		w.GetState() != "active" {
		t.Fatalf("WorkloadClass: %v %v", w, err)
	}
	// Plan 77 §4.6: a change keeps identity: strict; the option identity off turns it off.
	strict := proto.Clone(w.GetClass()).(*raftv1.PutWorkloadClass)
	strict.IdentityStrict = true
	if _, err := alice.Submit(ctx, Op(strict)); err != nil {
		t.Fatal(err)
	}
	if ch, err = alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app", MaxInstances: 5}); err != nil ||
		!ch.GetIdentityStrict() {
		t.Fatalf("a change of a strict class: %v %v", ch, err)
	}
	if _, err := alice.Submit(ctx, Op(ch)); err != nil {
		t.Fatal(err)
	}
	if w, _ := alice.WorkloadClass(ctx, "app"); !w.GetClass().GetIdentityStrict() {
		t.Fatalf("the class after a change: %v", w)
	}
	if ch, err = alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app", Identity: "off"}); err != nil ||
		ch.GetIdentityStrict() {
		t.Fatalf("identity off: %v %v", ch, err)
	}
	if _, err := alice.Submit(ctx, Op(ch)); err != nil {
		t.Fatal(err)
	}
	if ch, err = alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app", Identity: "on"}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, Op(ch)); err != nil {
		t.Fatal(err)
	}
	// Plan 77 step f: the flag -identity-strict (on, off; empty keeps the value).
	for _, c := range []struct{ identity, strict, want string }{
		{"", "bad", "on or off"},
		{"off", "on", "needs the option identity"},
	} {
		if _, err := alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app", Identity: c.identity,
			IdentityStrict: c.strict}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("identity %q, strict %q: %v", c.identity, c.strict, err)
		}
	}
	if ch, err = alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app", IdentityStrict: "on"}); err != nil ||
		!ch.GetIdentityStrict() {
		t.Fatalf("strict on: %v %v", ch, err)
	}
	if _, err := alice.Submit(ctx, Op(ch)); err != nil {
		t.Fatal(err)
	}
	if ch, err = alice.PutWorkloadClassOp(ctx, WorkloadClassSpec{Name: "app", IdentityStrict: "off"}); err != nil ||
		ch.GetIdentityStrict() {
		t.Fatalf("strict off: %v %v", ch, err)
	}
	if _, err := alice.Submit(ctx, Op(ch)); err != nil {
		t.Fatal(err)
	}
	// A class without a ServiceAccount has no join text: its instances join with a token of the class.
	if _, err := alice.WorkloadClassJoin(ctx, "app", time.Hour); err == nil ||
		!strings.Contains(err.Error(), "Kubernetes") {
		t.Errorf("the join text of a class without a cluster: %v", err)
	}
	// S-642 (SR-2026-12-29): the checks of the server before the value is written: a refused token leaves no file,
	// and ForgetToken removes the value of a token that the frontend did not submit.
	tokens := filepath.Join(t.TempDir(), "tokens")
	t.Setenv("MAGRATHEA_TOKEN_DIR", tokens)
	for _, c := range []struct {
		instance string
		uses     uint32
		valid    time.Duration
		want     string
	}{
		{"", 1001, time.Hour, "1000"},
		{"", 1, 25 * time.Hour, "lifetime"},
		{"Web_1", 1, time.Hour, "DNS label"},
	} {
		if _, _, err := alice.NewWorkloadToken(ctx, "app", c.instance, c.uses, c.valid); err == nil ||
			!strings.Contains(err.Error(), c.want) {
			t.Errorf("NewWorkloadToken(%q, %d, %s): %v, want %q", c.instance, c.uses, c.valid, err, c.want)
		}
	}
	if e, _ := os.ReadDir(tokens); len(e) != 0 {
		t.Errorf("the files of refused tokens: %v", e)
	}
	unused, _, err := alice.NewWorkloadToken(ctx, "app", "", 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ForgetToken(unused.GetId())
	if e, _ := os.ReadDir(tokens); len(e) != 0 {
		t.Errorf("the file after ForgetToken: %v", e)
	}
	tok, value, err := alice.NewWorkloadToken(ctx, "app", "web1", 2, time.Hour)
	if err != nil || !strings.HasPrefix(value, joindesc.WorkloadTokenPrefix) || tok.GetMaxUses() != 2 {
		t.Fatalf("NewWorkloadToken: %v %q %v", tok, value, err)
	}
	if _, err := alice.Submit(ctx, Op(tok)); err != nil {
		t.Fatal(err)
	}
	text, err := alice.JoinTextFor(ctx, tok.GetId())
	if err != nil {
		t.Fatal(err)
	}
	sd, err := joindesc.Parse(text)
	if err != nil || sd.GetToken() != value {
		t.Fatalf("the join text of the class token: %v %v", sd, err)
	}
	if w, _ = alice.WorkloadClass(ctx, "app"); len(w.GetTokens()) != 1 || w.GetTokens()[0].GetInstance() != "web1" {
		t.Fatalf("the open tokens: %v", w.GetTokens())
	}
	op, err := alice.WorkloadTokenRevokeOp(ctx, "app", tok.GetId())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, op); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.JoinTextFor(ctx, tok.GetId()); err == nil {
		t.Error("the join text of a revoked token")
	}
	if op, err = alice.WorkloadStateOp(ctx, "app", "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, op); err != nil {
		t.Fatal(err)
	}
	if w, _ = alice.WorkloadClass(ctx, "app"); w.GetState() != "suspended" {
		t.Fatalf("suspend: %v", w)
	}
	if op, err = alice.WorkloadClassRemoveOp(ctx, "app"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, op); err != nil {
		t.Fatal(err)
	}
	if w, err = alice.WorkloadClass(ctx, "app"); err != nil || w != nil {
		t.Fatalf("after the removal: %v %v", w, err)
	}
	if _, err := alice.WorkloadClassRemoveOp(ctx, "app"); err == nil {
		t.Error("the removal of a class that is not there")
	}
}
