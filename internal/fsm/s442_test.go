package fsm

import (
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestS442PendingNames (S-442, SR-2026-12-19): a service that waits for an approval does not reserve its names
// directly in the zone: a new login, device or record can take such a name, and the approval then refuses the
// service. The approval reserves the names. A node of an older release (without the gate check/fixes-0.52) reserves
// them at once.
func TestS442PendingNames(t *testing.T) {
	for _, gate := range []bool{false, true} {
		t.Run(map[bool]string{false: "older node", true: "gate"}[gate], func(t *testing.T) {
			n := newAdminNet(t)
			if gate {
				n.enableAll()
			} else { // the gates ratchet: the older features are the first report
				node := n.f.manifest.GetNodes()[0].GetId()
				older := slices.DeleteFunc(Features(), func(f string) bool { return f == featureFixes052 })
				mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node,
					BinaryVersion: "0.51.0", Features: older})))
			}
			web1, prf, key := n.keyedServiceHost("web1")
			share := n.group("share-web")
			mustApply(t, n.apply(n.changeSet(n.owner, ops(share, &raftv1.SetDeviceServices{Mode: ServicesProfiles}), nil)))
			mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutServiceOffer{TargetKind: "profile", TargetId: prf,
				Groups: []string{share.Id}, Max: 3, Approval: "none", ZoneNames: []string{"web*"}}), nil)))
			ts := n.now
			req := func(name string, zone ...string) []byte {
				ts++
				return n.serviceRequest(key, &signv1.DeviceServiceRequest{DeviceId: web1, TimeMs: ts, Name: name,
					Ports: []uint32{443}, Groups: []string{"share-web"}, ZoneNames: zone})
			}
			id := func(name string) (id, state string) {
				t.Helper()
				if err := n.db.QueryRow(`SELECT id, state FROM services WHERE name = ?`, name).Scan(&id, &state); err != nil {
					t.Fatal(err)
				}
				return id, state
			}
			// Outside the patterns of the offer: the service waits.
			mustApply(t, n.apply(req("shop", "bob")))
			shop, st := id("shop")
			if st != "pending" {
				t.Fatalf("shop: %s, want pending", st)
			}
			bob := &raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "bob", DisplayName: "Bob"}
			if !gate {
				wantReject(t, n.apply(n.changeSet(n.owner, ops(bob), nil)), "service")
				return
			}
			mustApply(t, n.apply(n.changeSet(n.owner, ops(bob), nil)))
			// The name is not free now: the approval refuses the service.
			wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveService{Id: shop, Ports: []uint32{443},
				Groups: []string{share.Id}, ZoneNames: []string{"bob"}}), nil)), "bob")
			// A name that is not free is refused already with the request.
			wantReject(t, n.apply(req("blog", "bob")), "bob")

			// Also the names inside the patterns of a waiting service wait. The approval reserves the names that are
			// still free.
			mustApply(t, n.apply(req("docs", "manual", "webdocs")))
			docs, st := id("docs")
			if st != "pending" {
				t.Fatalf("docs: %s, want pending", st)
			}
			var reserved int
			if err := n.db.QueryRow(`SELECT count(*) FROM service_names WHERE service_id = ?`, docs).Scan(&reserved); err != nil ||
				reserved != 0 {
				t.Errorf("the names of a waiting service: %d reserved, %v", reserved, err)
			}
			// Two waiting services can ask for the same name; the first approval takes it.
			mustApply(t, n.apply(req("help", "manual")))
			help, _ := id("help")
			mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveService{Id: docs, Ports: []uint32{443},
				Groups: []string{share.Id}, ZoneNames: []string{"manual", "webdocs"}}), nil)))
			if _, st := id("docs"); st != "active" {
				t.Errorf("docs after the approval: %s", st)
			}
			names, err := column(t.Context(), n.db, `SELECT name FROM service_names WHERE service_id = ? ORDER BY name`, docs)
			if err != nil || !slices.Equal(names, []string{"manual", "webdocs"}) {
				t.Errorf("the names after the approval: %v, %v", names, err)
			}
			wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.ApproveService{Id: help, Ports: []uint32{443},
				Groups: []string{share.Id}, ZoneNames: []string{"manual"}}), nil)), "manual")
		})
	}
}
