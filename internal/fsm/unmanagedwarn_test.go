package fsm

import (
	"bytes"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestUnmanagedGroupWarning (F42 of the security review of 0.11.0): the certificate of an unmanaged device has the
// groups of its issue; when a change takes a group away from the device, the review warns: the certificate goes on
// the blocklist until a new one.
func TestUnmanagedGroupWarning(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	day := int64(24 * time.Hour / time.Millisecond)
	id := newID(t, ids.Device, n.f.now)
	eng := n.group("eng")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * day},
		&raftv1.AddUnmanagedDevice{DeviceId: id, Name: "simon", OwnerUserId: n.owner.user,
			NebulaPubkey: bytes.Repeat([]byte{7}, 32), LifetimeMs: 30 * day},
		eng, &raftv1.SetDeviceGroups{DeviceId: id, GroupIds: []string{eng.Id}}), nil)))
	warns := func(o any) string {
		rv, err := Preview(ctx, n.db, n.owner.user, ops(o), n.now)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(rv.Warnings, "\n")
	}
	if w := warns(&raftv1.SetDeviceGroups{DeviceId: id}); !strings.Contains(w, "simon") || !strings.Contains(w, "blocklist") {
		t.Errorf("the removal of a group: %q", w)
	}
	if w := warns(n.group("ops")); strings.Contains(w, "blocklist") {
		t.Errorf("another change: %q", w)
	}
}
