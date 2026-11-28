package devfeature

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestNotices (question 174): the features of the configuration that this binary lacks, and the texts for the user.
func TestNotices(t *testing.T) {
	old := Features
	Features = []string{"device/have"}
	t.Cleanup(func() { Features = old })
	deadline := time.Date(2026, 12, 8, 10, 0, 0, 0, time.Local)
	b := &apiv1.ConfigBundle{DeviceFeatures: []*apiv1.DeviceFeature{
		{Name: "device/have", Phase: "enabled"},
		{Name: "device/new", Phase: "notice", DeadlineMs: deadline.UnixMilli()},
		{Name: "device/now", Phase: "enabled"},
	}}
	lack := Lacking(b)
	if len(lack) != 2 || lack[0].GetFeature() != "device/new" || lack[1].GetFeature() != "device/now" {
		t.Fatalf("lacking: %v", lack)
	}
	n := Notices(lack, "")
	if len(n) != 2 || !strings.Contains(n[0], "before 2026-12-08 10:00:00") || !strings.Contains(n[0], "device/new") ||
		!strings.Contains(n[1], "NECESSARY NOW") || !strings.Contains(n[1], "device/now") {
		t.Errorf("notices: %q", n)
	}
	// A refusal of the server nodes replaces the line of the enabled feature.
	n = Notices(lack, "update necessary: this agent lacks device/now")
	if len(n) != 2 || !strings.Contains(n[0], "refuse a new certificate") || !strings.Contains(n[1], "device/new") {
		t.Errorf("notices with a refusal: %q", n)
	}
	if n := Notices(Lacking(&apiv1.ConfigBundle{}), ""); len(n) != 0 {
		t.Errorf("no features: %q", n)
	}
}
