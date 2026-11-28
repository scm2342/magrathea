package server

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestReadyAfterVersionReport: a node is ready only when the state has the version report of its binary; before
// it, the feature gate refuses the features of this release ("no report"), for example a token with a proof key.
func TestReadyAfterVersionReport(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.Ready(ctx); err == nil || !strings.Contains(err.Error(), "version report") {
		t.Fatalf("ready before the version report: %v", err)
	}
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Ready(ctx); err != nil {
		t.Fatalf("not ready after the version report: %v", err)
	}
}
