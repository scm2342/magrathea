package fsm

import (
	"testing"

	"github.com/scm2342/magrathea/internal/passkeytest"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestAuthSettings: the methods of the network and the step-up for critical changes (release 0.12; plans/13,
// questions 133 and 140).
func TestAuthSettings(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp", "recovery")))
	passkeySession := func(s *signv1.Session) { s.StepUpAuth = []string{"webauthn"} }
	change := func(o any, edit func(*signv1.Session)) []byte {
		return n.changeSetV2(n.owner, ops(o), v2{stepUp: true, editSession: edit})
	}
	// refused: Preview refuses the operation too; the placeholder effects let the FSM decide at apply time.
	refused := func(o any, edit func(*signv1.Session)) []byte {
		return n.changeSetV2(n.owner, ops(o), v2{stepUp: true, editSession: edit, effects: make([]byte, 32)})
	}
	methods := func() string {
		ms, err := column(ctx, n.db, `SELECT method FROM network_auth_methods ORDER BY method`)
		if err != nil {
			t.Fatal(err)
		}
		return joinStrings(ms)
	}
	count := func(typ string) int {
		var c int
		if err := n.db.QueryRow(`SELECT count(*) FROM credentials WHERE type = ?`, typ).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}

	// The methods: password and totp stay; no unknown method; a method that goes loses its data.
	wantReject(t, n.apply(refused(&raftv1.SetAuthMethods{Methods: []string{"password", "webauthn"}}, nil)), "password and totp stay on")
	wantReject(t, n.apply(refused(&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "oidc"}}, nil)), "unknown")
	mustApply(t, n.apply(change(&raftv1.SetAuthMethods{Methods: []string{"password", "totp"}}, nil)))
	if methods() != "password,totp" || count("recovery") != 0 || count("password") != 1 {
		t.Fatalf("after the removal of recovery: %s, %d recovery records", methods(), count("recovery"))
	}
	var undo []byte
	if err := n.db.QueryRow(`SELECT undo FROM revisions ORDER BY number DESC LIMIT 1`).Scan(&undo); err != nil || undo != nil {
		t.Errorf("the removal of a method has an undo (%v)", err)
	}

	// The step-up policy webauthn needs the method and a passkey of each owner and admin.
	wantReject(t, n.apply(refused(&raftv1.SetStepUpCritical{Policy: StepUpWebAuthn}, nil)), "passkeys are off")
	mustApply(t, n.apply(change(&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "webauthn"}}, nil)))
	if u := n.lastUndo(); len(u) != 1 || joinStrings(u[0].GetSetAuthMethods().GetMethods()) != "password,totp" {
		t.Errorf("the undo of an addition: %v", u)
	}
	wantReject(t, n.apply(refused(&raftv1.SetStepUpCritical{Policy: StepUpWebAuthn}, nil)), "have no passkey yet: alice")
	wantReject(t, n.apply(refused(&raftv1.SetStepUpCritical{Policy: "pin"}, nil)), "any, webauthn")
	key, err := passkeytest.New()
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) {
		c.Records[0].PasskeyCredentialId, c.Records[0].PasskeyPublicKey = key.ID, key.COSE()
	}, "webauthn")))
	mustApply(t, n.apply(change(&raftv1.SetStepUpCritical{Policy: StepUpWebAuthn}, nil)))

	// Now a critical change needs a passkey in the approval (F21; before 0.14: a step-up with a passkey): also the
	// change back to any.
	wantReject(t, n.apply(change(&raftv1.SetStepUpCritical{Policy: StepUpAny}, passkeySession)), "passkey in the approval")
	wantReject(t, n.apply(refused(&raftv1.SetAuthMethods{Methods: []string{"password", "totp"}}, passkeySession)), "set it to any first")
	// The last passkey of the owner stays.
	var pk string
	if err := n.db.QueryRow(`SELECT id FROM credentials WHERE type = 'webauthn'`).Scan(&pk); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) { c.RemoveIds = []string{pk} })), "last passkey")
	// A change that is not critical needs no passkey.
	mustApply(t, n.apply(change(n.group("ops"), nil)))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetStepUpCritical{Policy: StepUpAny}),
		v2{stepUp: true, editAppr: assertWith(t, key, "localhost", "http://localhost:4000", nil)})))
	// A lowering of the approval requirements (plan 50) waits 72 hours of the voters.
	wantReject(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) { c.RemoveIds = []string{pk} })), "last passkey")
	mustApply(t, n.apply(n.backupStep(n.now+73*3600_000)))
	mustApply(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) { c.RemoveIds = []string{pk} })))
	if count("webauthn") != 0 {
		t.Fatal("the passkey was not removed")
	}
}

func joinStrings(l []string) string {
	out := ""
	for i, s := range l {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

// TestPasskeyGuardOfApprovalTable (plan 50 §5): while the approval requirements need a passkey, also only for the
// approvers, the last passkey of an owner or admin stays and the method webauthn stays on (the old policy of the
// step-up is any with this table).
func TestPasskeyGuardOfApprovalTable(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	change := func(o any) []byte { return n.changeSetV2(n.owner, ops(o), v2{stepUp: true}) }
	refused := func(o any) []byte {
		return n.changeSetV2(n.owner, ops(o), v2{stepUp: true, effects: make([]byte, 32)})
	}
	mustApply(t, n.apply(change(&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "webauthn"}})))
	key, err := passkeytest.New()
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) {
		c.Records[0].PasskeyCredentialId, c.Records[0].PasskeyPublicKey = key.ID, key.COSE()
	}, "webauthn")))
	tb := FloorTable()
	tb.Critical.ApproverStepUp = StepUpPasskey
	mustApply(t, n.apply(change(&raftv1.SetApprovalRequirements{Requirements: tb})))
	var policy string
	if err := n.db.QueryRow(`SELECT step_up_critical FROM networks`).Scan(&policy); err != nil || policy != StepUpAny {
		t.Fatalf("the policy of the step-up: %q %v", policy, err)
	}
	var pk string
	if err := n.db.QueryRow(`SELECT id FROM credentials WHERE type = 'webauthn'`).Scan(&pk); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) { c.RemoveIds = []string{pk} })),
		"approval requirements need a passkey")
	wantReject(t, n.apply(refused(&raftv1.SetAuthMethods{Methods: []string{"password", "totp"}})),
		"approval requirements need a passkey")
}

// TestPasskeyRemovalWithOtherAdmin (S-173): while the table needs a passkey, an owner with two passkeys removes one,
// also when another admin (carol) has none: the table has no new problem.
func TestPasskeyRemovalWithOtherAdmin(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob, carol := n.addUser("bob", "admin"), n.addUser("carol", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}, &raftv1.SetUserState{UserId: carol.user, State: "active"}), nil)))
	// Bob has a passkey (written directly: the helpers make the credentials of the owner); carol has none.
	if _, err := n.db.Exec(`INSERT INTO credentials VALUES ('crd_bob', ?, 'webauthn', x'01', 1, NULL, 0)`, bob.user); err != nil {
		t.Fatal(err)
	}
	if _, err := n.db.Exec(`INSERT INTO passkey_keys VALUES ('crd_bob', ?, x'01', x'01')`, bob.user); err != nil {
		t.Fatal(err)
	}
	both := v2{stepUp: true, approvers: []party{n.owner, bob}}
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "webauthn"}}), both)))
	for range 2 {
		key, err := passkeytest.New()
		if err != nil {
			t.Fatal(err)
		}
		mustApply(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) {
			c.Records[0].PasskeyCredentialId, c.Records[0].PasskeyPublicKey = key.ID, key.COSE()
		}, "webauthn")))
	}
	tb := FloorTable()
	tb.Critical.ApproverStepUp = StepUpPasskey
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetApprovalRequirements{Requirements: tb}), both)))
	var pk string
	if err := n.db.QueryRow(`SELECT id FROM credentials WHERE type = 'webauthn' AND user_id = ? LIMIT 1`, n.owner.user).Scan(&pk); err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) { c.RemoveIds = []string{pk} })))
}

// TestPasskeyRemovalUnderFloorFourEyes (S-173): with two owners and admins, the floor needs a second person at
// critical; when the approvers need a passkey, the second passkey holder can not remove the last own passkey.
func TestPasskeyRemovalUnderFloorFourEyes(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bob := n.addUser("bob", "admin")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"}), nil)))
	// Bob has a passkey (written directly: the helpers make the credentials of the owner).
	if _, err := n.db.Exec(`INSERT INTO credentials VALUES ('crd_bob', ?, 'webauthn', x'01', 1, NULL, 0)`, bob.user); err != nil {
		t.Fatal(err)
	}
	if _, err := n.db.Exec(`INSERT INTO passkey_keys VALUES ('crd_bob', ?, x'01', x'01')`, bob.user); err != nil {
		t.Fatal(err)
	}
	both := v2{stepUp: true, approvers: []party{n.owner, bob}}
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetAuthMethods{Methods: []string{"password", "totp", "webauthn"}}), both)))
	key, err := passkeytest.New()
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) {
		c.Records[0].PasskeyCredentialId, c.Records[0].PasskeyPublicKey = key.ID, key.COSE()
	}, "webauthn")))
	tb := FloorTable()
	tb.Critical.ApproverStepUp = StepUpPasskey
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetApprovalRequirements{Requirements: tb}), both)))
	var pk string
	if err := n.db.QueryRow(`SELECT id FROM credentials WHERE type = 'webauthn' AND user_id = ?`, n.owner.user).Scan(&pk); err != nil {
		t.Fatal(err)
	}
	wantReject(t, n.apply(n.credential(n.session(nil, nil), func(c *raftv1.CredentialChange) { c.RemoveIds = []string{pk} })),
		"approval requirements need a passkey")
}
