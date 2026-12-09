package fsm

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

func (n *adminNet) nodeID() string { return n.f.manifest.GetNodes()[0].GetId() }

// debugSession is a DeviceDebugSession that key signed.
func (n *adminNet) debugSession(key sign.Signer, s *raftv1.DebugSession) []byte {
	n.t.Helper()
	signed, err := sign.SignMessage(sign.PurposeDebugSession, s, key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_DEVICE_DEBUG_SESSION,
		&raftv1.DeviceDebugSession{Session: signed})
}

func (n *adminNet) debugQuery(id, device, scope, origin string, session *signv1.Signed) []byte {
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_DEBUG_QUERY, &raftv1.DebugQuery{
		Id: id, DeviceId: device, Scope: scope, Origin: origin, Session: session, TimeMs: n.now})
}

func (n *adminNet) debugAnswer(key sign.Signer, b *raftv1.DebugAnswerBody) []byte {
	n.t.Helper()
	signed, err := sign.SignMessage(sign.PurposeDebugAnswer, b, key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_DEBUG_ANSWER, &raftv1.DebugAnswer{Answer: signed})
}

// TestDebugMode (release 0.17, questions 135, 143, 144, 146): the gate, the session of the device (its signature,
// the limits, the order, the switch of the network), the queries (the role debugger, the open session, the scope,
// the consent for MCP), the answers (the device key, once, the size), the session of a service device.
func TestDebugMode(t *testing.T) {
	n := newAdminNet(t)
	dev, key := n.owner.device, n.owner.key
	on := &raftv1.DebugSession{DeviceId: dev, UntilMs: n.now + 3600_000, Scopes: []string{"state", "logs"}, TimeMs: n.now}
	debugger := ops(&raftv1.SetUserRoles{UserId: n.owner.user, Roles: []string{"owner", RoleDebugger}})

	// Before the gate: the command, and the role.
	wantReject(t, n.apply(n.debugSession(key, on)), "")
	wantReject(t, n.apply(n.changeSet(n.owner, debugger, nil)), "debugger")
	n.enableAll()
	mustApply(t, n.apply(n.changeSet(n.owner, debugger, nil)))

	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.debugSession(other, on)), "signature")
	long := &raftv1.DebugSession{DeviceId: dev, UntilMs: n.now + 8*24*3600_000, Scopes: []string{"state"}, TimeMs: n.now}
	wantReject(t, n.apply(n.debugSession(key, long)), "at most")
	wantReject(t, n.apply(n.debugSession(key, &raftv1.DebugSession{DeviceId: dev, UntilMs: n.now + 1000, TimeMs: n.now})), "scope")
	wantReject(t, n.apply(n.debugSession(key, &raftv1.DebugSession{DeviceId: dev, UntilMs: n.now + 1000,
		Scopes: []string{"files"}, TimeMs: n.now})), "files")
	mustApply(t, n.apply(n.debugSession(key, on)))
	wantReject(t, n.apply(n.debugSession(key, on)), "not newer")

	sess := n.session(nil, nil)
	// The fixture owner is invited (no credentials); a debugger is an active user.
	if _, err := n.db.Exec(`UPDATE users SET state = 'active' WHERE id = ?`, n.owner.user); err != nil {
		t.Fatal(err)
	}
	q1 := newID(t, ids.DebugQuery, n.f.now)
	wantReject(t, n.apply(n.debugQuery(q1, dev, "metrics", "", sess)), "scope metrics")
	wantReject(t, n.apply(n.debugQuery(q1, dev, "logs", "mcp", sess)), "MCP")
	wantReject(t, n.apply(n.debugQuery("dbq_bad", dev, "logs", "", sess)), "ID")
	forged := n.session(nil, other)
	wantReject(t, n.apply(n.debugQuery(q1, dev, "logs", "", forged)), "session signature")
	// S-05: a session before the last logout of the user at the IdP (back-channel logout) is refused.
	if _, err := n.db.Exec(`UPDATE users SET sessions_after_ms = ? WHERE id = ?`, n.now+1, n.owner.user); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.debugQuery(q1, dev, "logs", "", sess)), "last logout")
	if _, err := n.db.Exec(`UPDATE users SET sessions_after_ms = 0 WHERE id = ?`, n.owner.user); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.debugQuery(q1, dev, "logs", "", sess)))

	// The answer: only the device key, once, at most 256 KiB.
	ans := &raftv1.DebugAnswerBody{QueryId: q1, DeviceId: dev, Data: []byte("line 1\n"), TimeMs: n.now}
	wantReject(t, n.apply(n.debugAnswer(other, ans)), "signature")
	big := &raftv1.DebugAnswerBody{QueryId: q1, DeviceId: dev, Data: make([]byte, MaxDebugAnswer+1), TimeMs: n.now}
	wantReject(t, n.apply(n.debugAnswer(key, big)), "at most")
	wantReject(t, n.apply(n.debugAnswer(key, &raftv1.DebugAnswerBody{QueryId: "dbq_x", DeviceId: dev})), "no query")
	mustApply(t, n.apply(n.debugAnswer(key, ans)))
	wantReject(t, n.apply(n.debugAnswer(key, ans)), "has its answer")
	var data string
	if err := n.db.QueryRow(`SELECT data FROM debug_queries WHERE id = ?`, q1).Scan(&data); err != nil || data != "line 1\n" {
		t.Fatalf("the answer: %q %v", data, err)
	}

	// A user without the role debugger.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserRoles{UserId: n.owner.user, Roles: []string{"owner"}}), nil)))
	wantReject(t, n.apply(n.debugQuery(newID(t, ids.DebugQuery, n.f.now), dev, "logs", "", sess)), "role debugger")
	mustApply(t, n.apply(n.changeSet(n.owner, debugger, nil)))

	// The switch of the network ends all sessions and refuses new ones.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugAllowed{Allowed: false}), nil)))
	wantReject(t, n.apply(n.debugQuery(newID(t, ids.DebugQuery, n.f.now), dev, "logs", "", sess)), "no open debug session")
	n.now++
	wantReject(t, n.apply(n.debugSession(key, &raftv1.DebugSession{DeviceId: dev, UntilMs: n.now + 3600_000,
		Scopes: []string{"state"}, TimeMs: n.now})), "does not permit")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugAllowed{Allowed: true}), nil)))

	// MCP with the consent of the user.
	n.now++
	mustApply(t, n.apply(n.debugSession(key, &raftv1.DebugSession{DeviceId: dev, UntilMs: n.now + 3600_000,
		Scopes: []string{"state"}, Mcp: true, TimeMs: n.now})))
	mustApply(t, n.apply(n.debugQuery(newID(t, ids.DebugQuery, n.f.now), dev, "state", "mcp", sess)))
	rows, err := DebugSessions(t.Context(), n.db, n.now)
	if err != nil || len(rows) != 1 || !rows[0].MCP || strings.Join(rows[0].Scopes, ",") != "state" {
		t.Fatalf("the sessions: %+v %v", rows, err)
	}
	// Off by the user.
	n.now++
	mustApply(t, n.apply(n.debugSession(key, &raftv1.DebugSession{DeviceId: dev, TimeMs: n.now})))
	if rows, _ := DebugSessions(t.Context(), n.db, n.now); len(rows) != 0 {
		t.Fatalf("after off: %+v", rows)
	}

	// A device of a user: not by an admin. A device of a profile: only with debug_permitted.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugSession{DeviceId: dev, UntilMs: n.now + 3600_000,
		Scopes: []string{"state"}}), nil)), "only the user")
	prf := n.profile("kiosk")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf, n.token("kiosk", "profile", prf.Id, "auto", 0)), nil)))
	mustApply(t, n.apply(n.enroll("kiosk", "kiosk-1", nil)))
	var kiosk string
	if err := n.db.QueryRow(`SELECT id FROM devices WHERE name = 'kiosk-1'`).Scan(&kiosk); err != nil {
		t.Fatal(err)
	}
	set := ops(&raftv1.SetDebugSession{DeviceId: kiosk, UntilMs: n.now + 3600_000, Scopes: []string{"metrics"}})
	wantReject(t, n.apply(n.changeSet(n.owner, set, nil)), "does not permit")
	prf.DebugPermitted = true
	mustApply(t, n.apply(n.changeSet(n.owner, ops(prf), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, set, nil)))
	if rows, _ := DebugSessions(t.Context(), n.db, n.now); len(rows) != 1 || rows[0].Device != "kiosk-1" {
		t.Fatalf("the session of the kiosk: %+v", rows)
	}

	// S-01: a device with a user and a profile (question 195: an OIDC device gets the profile of the rules) is a
	// device of a user: only the user turns on its debug session, also when the profile permits it.
	if _, err := n.db.Exec(`UPDATE devices SET owner_profile_id = ? WHERE id = ?`, prf.Id, dev); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugSession{DeviceId: dev, UntilMs: n.now + 3600_000,
		Scopes: []string{"state"}}), nil)), "only the user")
	// Release 0.40 (plan 47 §6.1): an admin can end the session of a device of a user (the safe direction).
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugSession{DeviceId: dev}), nil)))
}
