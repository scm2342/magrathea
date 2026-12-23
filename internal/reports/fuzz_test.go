package reports

import (
	"testing"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// FuzzCheck (plan 65 §10): the check of a report from a device (an input of a client, ADR-0014) and the window of the
// leader do not panic, and a report that the check takes stays within the size of the version.
func FuzzCheck(f *testing.F) {
	g := grant(consent.ClassHealth, consent.LevelIdentified, consent.ClassServices, consent.LevelAnonymous,
		consent.ClassPeerKinds, consent.LevelAnonymous, consent.ClassPeers, consent.LevelIdentified)
	for _, r := range Build(input(g)) {
		b, _ := proto.Marshal(r)
		f.Add(b)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := &signv1.DeviceReport{}
		if proto.Unmarshal(b, r) != nil {
			return
		}
		if Check(r, g) != nil {
			return
		}
		if proto.Size(r) > int(g.GetMaxReportBytes()) {
			t.Fatalf("a report of %d bytes passed", proto.Size(r))
		}
		w := NewWindow(0, "doc_1", nil)
		w.Add("usr_1", r)
		w.Close(1)
	})
}
