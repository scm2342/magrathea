package devclient

import (
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestCaptureNotice (plan 75 §5): a running local diagnostic capture is a notice of each frontend, with its end and
// the way to stop it.
func TestCaptureNotice(t *testing.T) {
	now := time.Unix(1767225600, 0)
	if n := DebugNotices(&localv1.GetStatusResponse{}, now); len(n) != 0 {
		t.Fatalf("without a capture: %v", n)
	}
	n := DebugNotices(&localv1.GetStatusResponse{CaptureUntilMs: now.Add(30 * time.Minute).UnixMilli()}, now)
	if len(n) != 1 || !strings.Contains(n[0], "local diagnostic capture runs on this device until") ||
		!strings.Contains(n[0], "magrathea debug capture stop") {
		t.Fatalf("with a capture: %v", n)
	}
	if n := DebugNotices(&localv1.GetStatusResponse{CaptureUntilMs: now.Add(-time.Minute).UnixMilli()}, now); len(n) != 0 {
		t.Fatalf("after the end: %v", n)
	}
}
