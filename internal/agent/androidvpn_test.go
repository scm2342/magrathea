package agent

import (
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestPostureAndroidVpn (release 0.35, plan 28, question 311): the posture report has the kill switch of Android when
// the platform gives it (the app); a change makes the next step of the loop send the report.
func TestPostureAndroidVpn(t *testing.T) {
	dir := t.TempDir()
	l := newAgent(dir, time.Now)
	l.state = &State{DeviceID: "dev_1"}
	if p := l.posture(1); p.GetAndroidVpn() != nil {
		t.Errorf("Linux: %v", p.GetAndroidVpn())
	}
	var sw *apiv1.AndroidVpn
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1,
		AndroidVpn: func() *apiv1.AndroidVpn { return sw }})
	a.state = &State{DeviceID: "dev_1"}
	if p := a.posture(1); p.GetAndroidVpn() != nil {
		t.Errorf("not read yet: %v", p.GetAndroidVpn())
	}
	sw = &apiv1.AndroidVpn{AlwaysOn: true}
	if p := a.posture(1); !proto.Equal(p.GetAndroidVpn(), sw) {
		t.Errorf("got %v", p.GetAndroidVpn())
	}
	a.lastReport.Store(time.Now().UnixMilli())
	a.ReportSoon()
	if a.lastReport.Load() != 0 {
		t.Error("ReportSoon: the next step does not send the report")
	}
}
