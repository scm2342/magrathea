package agent

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestStatusRestrictions (plan 79 §4.10): the status of the agent has the causes of the restriction and the notices
// of the bundle, for magrathea status, the tray, the web GUI and the Android app.
func TestStatusRestrictions(t *testing.T) {
	a := newAgent(t.TempDir(), time.Now)
	a.state = &State{DeviceID: "dev_1", DeviceState: "active"}
	list := []*apiv1.Restriction{{Cause: "gatekeeper", Gatekeeper: "wonko", SinceMs: 1, Text: "Turn on the disk encryption."},
		{Cause: "notice", Gatekeeper: "zaphod", DeadlineMs: 2}}
	raw, _ := proto.Marshal(&apiv1.ConfigBundle{Restrictions: list})
	if _, err := a.gens.Write(map[string][]byte{"bundle.pb": raw}); err != nil {
		t.Fatal(err)
	}
	st := a.Status()
	if len(st.GetRestrictions()) != 2 || !proto.Equal(st.GetRestrictions()[0], list[0]) ||
		!proto.Equal(st.GetRestrictions()[1], list[1]) {
		t.Errorf("the restrictions of the status: %v", st.GetRestrictions())
	}
}
