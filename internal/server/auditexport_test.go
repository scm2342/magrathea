package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/auditchain"
	"github.com/scm2342/magrathea/internal/auditexport"
	"github.com/scm2342/magrathea/internal/telemetry"
)

type sinkFunc struct{ got []auditchain.Linked }

func (s *sinkFunc) Name() string { return "test" }
func (s *sinkFunc) Send(_ context.Context, e []auditchain.Linked) error {
	s.got = append(s.got, e...)
	return nil
}
func (s *sinkFunc) Close() error { return nil }

// TestExportAudit (F22, F36): the node exports its own events after the chain, with their number and hash, once.
func TestExportAudit(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		e.srv.audit(ctx, "usr_x", "test.event", fmt.Sprint(i), nil)
	}
	if _, err := e.srv.ReplicateAuditLogOnce(ctx); err != nil {
		t.Fatal(err)
	}
	s := &sinkFunc{}
	e.srv.ExportAudit(ctx, []auditexport.Sink{s})
	e.srv.ExportAudit(ctx, []auditexport.Sink{s})
	if len(s.got) != 3 || s.got[0].Seq != 1 || s.got[2].Target != "2" || s.got[0].NodeID != e.srv.cfg.NodeID {
		t.Fatalf("exported %+v", s.got)
	}
	if _, err := auditchain.Verify(s.got); err != nil {
		t.Error(err)
	}
	if !strings.Contains(exportedMetrics(e), `magrathea_audit_exported_total{result="ok",sink="test"} 3`) {
		t.Error(exportedMetrics(e))
	}
}

func exportedMetrics(e *env) string {
	text, _ := telemetry.Text(e.reg)
	return text
}
