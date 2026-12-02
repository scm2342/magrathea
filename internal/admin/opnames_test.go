package admin

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestOpText (release 0.28): the IDs of an operation show with their names; an unknown ID stays.
func TestOpText(t *testing.T) {
	grp, dev := "grp_01M8T0K3R4Q5W6E7R8T9Y0U1I2", "dev_01M8T0K3R4Q5W6E7R8T9Y0U1I3"
	op := Op(&raftv1.SetDeviceGroups{DeviceId: dev, GroupIds: []string{grp, "grp_01M8T0K3R4Q5W6E7R8T9Y0U1XX"}})
	got := OpText(op, Names{grp: "kiosks", dev: "laptop"})
	for _, want := range []string{`"laptop (` + dev + `)"`, `"kiosks (` + grp + `)"`, `"grp_01M8T0K3R4Q5W6E7R8T9Y0U1XX"`} {
		if !strings.Contains(got, want) {
			t.Errorf("OpText without %s:\n%s", want, got)
		}
	}
	if OpText(op, nil) == got {
		t.Error("no names: the text must be the plain JSON")
	}
}
