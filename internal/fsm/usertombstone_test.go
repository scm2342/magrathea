package fsm

import (
	"bytes"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestRemovedUserOperations (S-93, SR-2026-12-04): after the gate check/fixes-0.34, an operation on a removed user is
// refused: a removed user that is active again gets a token, and its device stops the policy model of the network.
// AddUnmanagedDevice also refuses a disabled owner (F34).
func TestRemovedUserOperations(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob", "viewer")
	carol := n.addUser("carol", "viewer")
	g := n.group("staff")
	day := int64(24 * time.Hour / time.Millisecond)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, &raftv1.SetUnmanagedClients{MaxLifetimeMs: 90 * day}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveUser{UserId: bob.user}), nil)))
	key := byte(0)
	unmanaged := func(owner string) *raftv1.AddUnmanagedDevice {
		key++
		return &raftv1.AddUnmanagedDevice{DeviceId: newID(t, ids.Device, n.f.now), Name: "simon-" + strings.ToLower(owner[len(owner)-4:]),
			OwnerUserId: owner, NebulaPubkey: bytes.Repeat([]byte{key}, 32), LifetimeMs: 30 * day}
	}
	for name, op := range map[string]any{
		"enable":    &raftv1.SetUserState{UserId: bob.user, State: "active"},
		"roles":     &raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"admin"}},
		"members":   &raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{bob.user}},
		"unmanaged": unmanaged(bob.user),
	} {
		t.Run(name, func(t *testing.T) { wantReject(t, n.apply(n.changeSet(n.owner, ops(op), nil)), "removed") })
	}
	// A disabled owner of an unmanaged device (F34).
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: carol.user, State: "disabled"}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(unmanaged(carol.user)), nil)), "disabled")
}
