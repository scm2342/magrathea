package fsm

import (
	"context"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestLoginNames (question 520, plan 61 §6, R-03): with the gate check/login-names, a login and the name of a device,
// a node or a peer exclude each other, also a removed login, for each operation that makes such a name; without the
// gate the old rules stay (a node of release 0.50 has the same result).
func TestLoginNames(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	n.enableAll()
	carol := n.addUser("carol") // the device carol-pc
	net := n.f.payload.GetNetworkId()
	user := func(login string) *raftv1.CreateUser {
		return &raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: login, DisplayName: login}
	}
	// A new login that is the name of a device.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(user("carol-pc")), nil)), "in use by a device")
	// A new device name that is a login: the rename, the enrollment.
	wantReject(t, n.apply(n.changeSet(carol, ops(&raftv1.RenameDevice{DeviceId: carol.device, Name: "carol"}), nil)),
		"the login of a user")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.token("t-c2", "user", carol.user, "auto", 1)), nil)))
	wantReject(t, n.apply(n.enroll("t-c2", "carol", nil)), "the login of a user")
	// A removed login stays reserved.
	n.exec(`UPDATE users SET removed_login = 'zed' WHERE id = ?`, carol.user)
	wantReject(t, n.apply(n.changeSet(carol, ops(&raftv1.RenameDevice{DeviceId: carol.device, Name: "zed"}), nil)),
		"the login of a user")
	// A node name that is a login.
	sreq, req := n.newNodeRequest("carol")
	good := n.nextManifest(withNode(req, signv1.ManifestNode_ROLE_VOTER), n.f.root)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddNode{Request: sreq, Role: "voter", Manifest: good}), nil)),
		"the login of a user")
	// The automatic login of an OIDC user skips a device name.
	if login, err := FreeLogin(context.Background(), n.db, net, "carol-pc", true); err != nil || login != "carol-pc-2" {
		t.Errorf("FreeLogin with the gate: %q, %v", login, err)
	}
	if login, err := FreeLogin(context.Background(), n.db, net, "carol-pc", false); err != nil || login != "carol-pc" {
		t.Errorf("FreeLogin without the gate: %q, %v", login, err)
	}
}

// TestLoginNamesWithoutGate: while a node lacks check/login-names, a login can be the name of a device and the
// opposite (the rules of release 0.50).
func TestLoginNamesWithoutGate(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(featureLoginNames)
	carol := n.addUser("carol")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "carol-pc",
		DisplayName: "x"}), nil)))
	mustApply(t, n.apply(n.changeSet(carol, ops(&raftv1.RenameDevice{DeviceId: carol.device, Name: "carol"}), nil)))
}
