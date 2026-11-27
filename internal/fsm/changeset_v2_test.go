package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// v2 are the options of changeSetV2.
type v2 struct {
	approvers   []party                 // default: the author
	stepUp      bool                    // each approval has a session with a valid step-up
	editSession func(*signv1.Session)   // changes each session
	effects     []byte                  // default: the effects of Preview
	editCS      func(*raftv1.ChangeSet) // changes the change set before the signature
	editAppr    func(*raftv1.Approval)  // changes each approval last, before the signature
	// sessionForCS: the step-up of each session is for this change set (Session.step_up_change_set, F31/141)
	sessionForCS bool
}

// changeSetV2 returns an ApplyChangeSet version 2 of author (plans/19).
func (n *adminNet) changeSetV2(author party, list []*raftv1.Operation, o v2) []byte {
	t := n.t
	t.Helper()
	if o.effects == nil {
		rv, err := Preview(ctx, n.db, author.user, list, n.now)
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		h := rv.Effects.Hash()
		o.effects = h[:]
	}
	approvers := o.approvers
	if approvers == nil {
		approvers = []party{author}
	}
	data := n.changeSet(author, list, func(b *csBuild) {
		if o.editCS != nil {
			o.editCS(b.cs)
		}
		b.approvers = approvers
		b.editAppr = func(i int, a *raftv1.Approval) {
			a.EffectsHash = o.effects
			if o.stepUp {
				p := approvers[i]
				a.Session = n.session(func(s *signv1.Session) {
					s.UserId, s.DeviceId = p.user, p.device
					if o.sessionForCS {
						s.StepUpChangeSet = a.GetChangeSetHash()
					}
					if o.editSession != nil {
						o.editSession(s)
					}
				}, nil)
			}
			if o.editAppr != nil {
				o.editAppr(a)
			}
		}
	})
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(data, env); err != nil {
		t.Fatal(err)
	}
	env.Version = 2
	out, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestChangeSetV2(t *testing.T) {
	n := newAdminNet(t)
	// Version 1 before the first version 2: a second admin (active) and a user without roles.
	bob := n.addUser("bob", "admin")
	carol := n.addUser("carol")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"},
		&raftv1.SetUserState{UserId: bob.user, State: "active"},
		&raftv1.SetUserState{UserId: carol.user, State: "active"}), nil)))

	// Low: the author alone, without a step-up. Then version 1 is refused.
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("ops")), v2{})))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.group("dev")), nil)), "version 1 is not permitted")

	// Medium: a step-up for each approval, and the effects that the FSM calculates.
	user := func() []*raftv1.Operation {
		return ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "dave", DisplayName: "Dave"})
	}
	wantReject(t, n.apply(n.changeSetV2(n.owner, user(), v2{})), "needs a step-up")
	wantReject(t, n.apply(n.changeSetV2(n.owner, user(), v2{stepUp: true,
		editSession: func(s *signv1.Session) { s.StepUpUntilMs = n.now - 1 }})), "step-up of the session is expired")
	wantReject(t, n.apply(n.changeSetV2(n.owner, user(), v2{stepUp: true,
		editSession: func(s *signv1.Session) { s.DeviceId = bob.device }})), "another user or device")
	wantReject(t, n.apply(n.changeSetV2(n.owner, user(), v2{stepUp: true, effects: make([]byte, 32)})), "effects")
	mustApply(t, n.apply(n.changeSetV2(n.owner, user(), v2{stepUp: true})))

	// High (disable a user) with two active admins: four-eyes.
	disable := ops(&raftv1.SetUserState{UserId: carol.user, State: "disabled"})
	wantReject(t, n.apply(n.changeSetV2(n.owner, disable, v2{stepUp: true})), "four-eyes")
	// The second approver of a user without an admin role does not count.
	wantReject(t, n.apply(n.changeSetV2(n.owner, disable, v2{stepUp: true, approvers: []party{n.owner, carol}})), "")
	mustApply(t, n.apply(n.changeSetV2(n.owner, disable, v2{stepUp: true, approvers: []party{n.owner, bob}})))

	// Critical (roles) with the second admin.
	roles := ops(&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"approver"}})
	wantReject(t, n.apply(n.changeSetV2(n.owner, roles, v2{stepUp: true})), "four-eyes")
	mustApply(t, n.apply(n.changeSetV2(n.owner, roles, v2{stepUp: true, approvers: []party{n.owner, bob}})))

	// Now only one admin: the author alone with a step-up (a second admin must be possible).
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetUserRoles{UserId: bob.user, Roles: []string{"admin"}}),
		v2{stepUp: true})))
	// The applied version-2 change sets record their effects hash (low, medium, high, critical, the last one).
	var count int
	if err := n.db.QueryRow(`SELECT count(*) FROM change_sets WHERE length(effects_hash) = 32 AND state = 'applied'`).Scan(&count); err != nil || count != 5 {
		t.Errorf("%d version-2 change sets with an effects hash, want 5 (%v)", count, err)
	}
}
