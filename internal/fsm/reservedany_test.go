package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestReservedAny (F19 of the security review of 0.11.0): Nebula reads the group any as each host; any is not a
// group name and not a login (the compiler test in internal/policy covers group:any in a policy).
func TestReservedAny(t *testing.T) {
	n := newAdminNet(t)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateGroup{Id: newID(t, ids.Group, n.f.now), Name: "any"}), nil)),
		"reserved")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "any",
		DisplayName: "x"}), nil)), "reserved")
}
