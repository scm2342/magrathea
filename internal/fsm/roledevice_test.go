package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestOidcRoleDevice (S-16, H-1 of the second assessment of 2026-12-01; question 229, ADR-0057): one credential node
// enrolls an OIDC device for a user with a role (here: a forged entry of the node for the owner). With role-waits
// (the default), the device is active, but a session of it does not count for the roles until an approver confirms
// the device; device-waits makes the device wait; none has no limit.
func TestOidcRoleDevice(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.apply(change(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}},
		&raftv1.SetUserIdp{UserId: n.owner.user, IdpId: idp, IdpKey: "sub-owner"},
		&raftv1.SetUserRoles{UserId: n.owner.user, Roles: []string{"owner", RoleDebugger}})))
	if _, err := n.db.Exec(`UPDATE users SET state = 'active' WHERE id = ?`, n.owner.user); err != nil {
		t.Fatal(err)
	}
	forged := func(name string) string {
		t.Helper()
		o := n.oidcDevice("corp", name, func(o *raftv1.EnrollOidcDevice) {
			o.IdpId, o.IdpKey, o.UserId = idp, "sub-owner", n.owner.user
		})
		mustApply(t, n.apply(n.enrollOidc(o)))
		return o.GetDevice().GetDeviceId()
	}
	evil := forged("evil")
	var state string
	var mark bool
	if err := n.db.QueryRow(`SELECT state, oidc_unconfirmed FROM devices WHERE id = ?`, evil).Scan(&state, &mark); err != nil ||
		state != "active" || !mark {
		t.Fatalf("the OIDC device of the owner: %s %v %v", state, mark, err)
	}
	// A debug session of the own device of the owner, and a query with a session of the OIDC device.
	mustApply(t, n.apply(n.debugSession(n.owner.key, &raftv1.DebugSession{DeviceId: n.owner.device, UntilMs: n.now + 3600_000,
		Scopes: []string{"state"}, TimeMs: n.now})))
	sess := n.session(func(s *signv1.Session) { s.DeviceId = evil }, nil)
	wantReject(t, n.apply(n.debugQuery(newID(t, ids.DebugQuery, n.f.now), n.owner.device, "state", "", sess)), "confirm")
	// An approver confirms the device: its sessions count.
	mustApply(t, n.apply(change(&raftv1.ConfirmOidcDevice{DeviceId: evil})))
	mustApply(t, n.apply(n.debugQuery(newID(t, ids.DebugQuery, n.f.now), n.owner.device, "state", "", sess)))

	// device-waits: the next OIDC device of a user with a role waits for an approver.
	mustApply(t, n.apply(change(&raftv1.SetOidcRoleDevice{Mode: "device-waits"})))
	if err := n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, forged("evil-2")).Scan(&state); err != nil || state != "pending" {
		t.Errorf("device-waits: %s %v", state, err)
	}
	// none: no mark.
	mustApply(t, n.apply(change(&raftv1.SetOidcRoleDevice{Mode: "none"})))
	if err := n.db.QueryRow(`SELECT oidc_unconfirmed FROM devices WHERE id = ?`, forged("evil-3")).Scan(&mark); err != nil || mark {
		t.Errorf("none: the mark %v %v", mark, err)
	}
	if _, err := Preview(t.Context(), n.db, n.owner.user, ops(&raftv1.SetOidcRoleDevice{Mode: "sometimes"}), n.now); err == nil {
		t.Error("an unknown mode")
	}
}
