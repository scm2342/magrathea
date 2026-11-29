package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestRemoveUser (release 0.17, question 176): the gate; a policy with user:<login> refuses the removal; the
// removal revokes the devices and the open tokens, deletes the roles and the group memberships, and frees the
// login for a new user; no second removal, no removal of the own user.
func TestRemoveUser(t *testing.T) {
	n := newAdminNet(t)
	bob := n.addUser("bob", "viewer")
	g := n.group("staff")
	open := n.token("open-bob", "user", bob.user, "auto", 1)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, open, &raftv1.SetGroupMembers{GroupId: g.Id, UserIds: []string{bob.user}},
		&raftv1.SetPolicy{Text: "allow from user:bob to any icmp\n"}), nil)))
	remove := ops(&raftv1.RemoveUser{UserId: bob.user})

	wantReject(t, n.apply(n.changeSet(n.owner, remove, nil)), "operation 56")
	n.enableAll()
	wantReject(t, n.apply(n.changeSet(n.owner, remove, nil)), "the policy names user:bob (line 1)")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPolicy{Text: "allow from group:staff to any icmp\n"}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RemoveUser{UserId: n.owner.user}), nil)), "your own user")
	mustApply(t, n.apply(n.changeSet(n.owner, remove, nil)))

	var login, removed, state string
	if err := n.db.QueryRow(`SELECT login, removed_login, state FROM users WHERE id = ?`, bob.user).Scan(&login, &removed, &state); err != nil ||
		login != bob.user || removed != "bob" || state != "disabled" {
		t.Fatalf("the tombstone: %q %q %q %v", login, removed, state, err)
	}
	if st, _ := n.deviceStateOf(bob.device); st != "revoked" {
		t.Errorf("the device of bob: %s", st)
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM tokens WHERE user_id = ? AND revoked_ms IS NULL`: 0,
		`SELECT count(*) FROM user_roles WHERE user_id = ?`:                    0,
		`SELECT count(*) FROM user_groups WHERE user_id = ?`:                   0,
		`SELECT count(*) FROM credentials WHERE user_id = ?`:                   0,
	} {
		var got int
		if err := n.db.QueryRow(q, bob.user).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %d %v", q, got, err)
		}
	}
	wantReject(t, n.apply(n.changeSet(n.owner, remove, nil)), "removed already")
	// The login is free: a new bob, without the groups and the devices of the old one.
	nb := &raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "bob", DisplayName: "Bob 2"}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(nb), nil)))
	var groups int
	if err := n.db.QueryRow(`SELECT count(*) FROM user_groups WHERE user_id = ?`, nb.Id).Scan(&groups); err != nil || groups != 0 {
		t.Errorf("the groups of the new bob: %d %v", groups, err)
	}
}

func (n *adminNet) deviceStateOf(id string) (string, error) {
	var st string
	err := n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, id).Scan(&st)
	return st, err
}
