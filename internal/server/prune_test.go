package server

import (
	"context"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestPruneAuditSubmit (F22, F36 of the security review): the leader submits the newest freshness statement of
// the voters for the retention of the audit log, once for each statement.
func TestPruneAuditSubmit(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if sent, err := e.srv.PruneAudit(ctx); err != nil || sent {
		t.Fatalf("without a statement: %v %v", sent, err)
	}
	m, err := e.srv.CurrentManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := freshness.Body(e.net.Fingerprint, m.GetVersion(), freshness.Hour(time.Now()))
	stmt, err := sign.Sign(sign.PurposeFreshness, body, e.srv.signer)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetFreshness(func() *signv1.Signed { return stmt })
	if sent, err := e.srv.PruneAudit(ctx); err != nil || !sent {
		t.Fatalf("with a statement: %v %v", sent, err)
	}
	if sent, err := e.srv.PruneAudit(ctx); err != nil || sent {
		t.Fatalf("the same statement again: %v %v", sent, err)
	}
}
