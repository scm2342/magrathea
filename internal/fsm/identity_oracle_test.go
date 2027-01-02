package fsm

import (
	"database/sql"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
	"github.com/scm2342/magrathea/internal/store"
	"google.golang.org/protobuf/proto"
)

// TestIdentityFieldsOracle (plan 77 §6): for random states, the identity fields of the set queries (identityCurrent)
// are the projection of statemodel.Entitlement for each device, token and lease, with the lifetime; an error of the
// one is an error of the other.
func TestIdentityFieldsOracle(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	var users, groups, profiles []string
	for i := range 3 {
		users = append(users, n.addUser(fmt.Sprintf("user%d", i)).user)
	}
	for i := range 5 {
		g := n.group(fmt.Sprintf("g%d", i))
		mustApply(t, n.apply(n.changeSet(n.owner, ops(g), nil)))
		groups = append(groups, g.Id)
	}
	for i := range 3 {
		p := n.profile(fmt.Sprintf("p%d", i), groups[i])
		p.OutageBudgetMs = int64(i+1) * 3600_000
		tok := n.token(fmt.Sprintf("tv%d", i), "profile", p.Id, "auto", 0)
		mustApply(t, n.apply(n.changeSet(n.owner, ops(p, tok), nil)))
		mustApply(t, n.apply(n.enroll(fmt.Sprintf("tv%d", i), fmt.Sprintf("pd%d", i), nil)))
		profiles = append(profiles, p.Id)
	}
	mustApply(t, n.apply(n.leaseOf(8)))
	// A workload class with an instance (mg:service, the suspension) and an unmanaged device.
	devices, _ := column(ctx, n.db, `SELECT id FROM devices ORDER BY id`)
	n.exec(`INSERT INTO workload_classes (id, network_id, name, profile_id, max_instances, token_lifetime_ms, identity,
		state, created_ms, updated_ms) SELECT 'wlc_1', network_id, 'w', ?, 10, 1000, 1, 'active', 1, 1 FROM profiles WHERE id = ?`,
		profiles[2], profiles[2])
	n.exec(`INSERT INTO unmanaged_devices VALUES (?, 86400000, 0, 172800000)`, devices[1])
	// Plan 79 §4.12: a gatekeeper of the group g0 (its causes, the exemptions, a device that leaves the scope).
	n.exec(`INSERT INTO gatekeepers (id, network_id, name, public_key, key_id, scope_kind, scope_id, mode, fresh_ms,
		grace_ms, join_grace_ms, brake_count, brake_percent, window_count, window_percent, presence, help, created_ms,
		expires_ms) SELECT 'gtk_1', id, 'wonko', randomblob(32), 'k1', 'group', ?, 'verdict', 1, 1, 0, 1, 0, 1, 0, 0, '', 1,
		9e15 FROM networks`, groups[0])

	rnd := rand.New(rand.NewPCG(77, 2))
	pick := func(list []string) string { return list[rnd.IntN(len(list))] }
	rg := rand.New(rand.NewPCG(79, 1))
	gpick := func(list []string) string { return list[rg.IntN(len(list))] }
	rd := rand.New(rand.NewPCG(79, 8)) // plan 79 §4.8: a destination for the repair leaves the scope
	rw := rand.New(rand.NewPCG(79, 3)) // S-668: the restrict verdicts without a cause and the held verdicts
	states := []string{"active", "active", "active", "pending", "quarantined", "lapsed", "suspended", "revoked"}
	managed := append([]string{devices[0]}, devices[2:]...) // devices[1] is unmanaged: never in a scope
	for round := range 60 {
		for range 4 {
			switch rnd.IntN(14) {
			case 0:
				n.exec(`UPDATE devices SET state = ? WHERE id = ?`, pick(states), pick(devices))
			case 1:
				n.exec(`UPDATE devices SET restricted_until_ms = ? WHERE id = ?`, []any{nil, 5}[rnd.IntN(2)], pick(devices))
			case 2:
				n.exec(`UPDATE devices SET consent_restricted_ms = ? WHERE id = ?`, []any{nil, 5}[rnd.IntN(2)], pick(devices))
			case 3:
				n.exec(`INSERT OR IGNORE INTO device_groups VALUES (?, ?)`, pick(devices), pick(groups))
			case 4:
				n.exec(`DELETE FROM device_groups WHERE group_id = ?`, pick(groups))
			case 5:
				n.exec(`INSERT OR IGNORE INTO user_groups VALUES (?, ?)`, pick(users), pick(groups))
			case 6:
				n.exec(`INSERT OR IGNORE INTO profile_groups VALUES (?, ?)`, pick(profiles), pick(groups))
			case 7:
				n.exec(`DELETE FROM profile_groups WHERE profile_id = ?`, pick(profiles))
			case 8:
				n.exec(`UPDATE groups SET deleted_ms = ? WHERE id = ?`, []any{nil, 5}[rnd.IntN(2)], pick(groups))
			case 9:
				if rnd.IntN(4) == 0 { // rarely: a name that pki.CheckGroupName refuses
					n.exec(`UPDATE groups SET name = ? WHERE id = ?`, []string{"Bad Name", "mg:x", "u:x"}[rnd.IntN(3)], pick(groups))
				} else {
					n.exec(`UPDATE groups SET name = 'n' || abs(random() % 1000) WHERE id = ? AND deleted_ms IS NOT NULL`, pick(groups))
				}
			case 10:
				n.exec(`UPDATE tokens SET revoked_ms = ?, approval_mode = ? WHERE id IN (SELECT id FROM tokens WHERE kind = 'profile'
					ORDER BY id LIMIT 1 OFFSET ?)`, []any{nil, 5}[rnd.IntN(2)],
					[]string{"auto", "auto-restricted", "approval", "holding"}[rnd.IntN(4)], rnd.IntN(3))
			case 11:
				n.exec(`UPDATE nodes SET state = ?`, []string{"active", "removed"}[rnd.IntN(2)])
			case 12:
				n.exec(`DELETE FROM ip_leases WHERE host_number IN (SELECT host_number FROM ip_leases ORDER BY host_number LIMIT 1)`)
			case 13:
				d := pick(devices)
				n.exec(`DELETE FROM workload_instances`)
				n.exec(`INSERT INTO workload_instances (device_id, class_id, name, keys, enrolled_ms) VALUES (?, 'wlc_1', 'i', 'memory', 1)`, d)
				n.exec(`UPDATE workload_classes SET state = ?`, []string{"active", "suspended"}[rnd.IntN(2)])
			}
			switch rg.IntN(3) { // plan 79 §4.12: the gatekeeper
			case 0: // a cause of the gatekeeper
				if rg.IntN(2) == 0 {
					n.exec(`INSERT OR IGNORE INTO device_restrictions VALUES (?, 'gtk_1', 'verdict', 1, 0, 'r', '')`, gpick(devices))
				} else {
					n.exec(`DELETE FROM device_restrictions WHERE device_id = ?`, gpick(devices))
				}
			case 1: // an exemption, and the time of the state
				n.exec(`INSERT OR REPLACE INTO device_exemptions VALUES (?, ?, 'x', 'r', 0)`, gpick(devices),
					[]int64{0, 1 << 50}[rg.IntN(2)])
				n.exec(`UPDATE networks SET consent_step_ms = ?`, []int64{0, 1 << 51}[rg.IntN(2)])
			case 2: // the scope, the mode, the pause and the stop of the mode required; a first verdict; a join grace
				n.exec(`UPDATE gatekeepers SET scope_id = ?, mode = ?, paused_ms = ?, required_stopped_ms = ?`, gpick(groups),
					[]string{"verdict", "required"}[rg.IntN(2)], []any{nil, 5}[rg.IntN(2)], []any{nil, nil, 5}[rg.IntN(3)])
				n.exec(`INSERT OR IGNORE INTO gatekeeper_verdicts VALUES ('gtk_1', ?, 'ok', '', '', 1, 0, '', 1)`, gpick(devices))
				if rg.IntN(2) == 0 {
					n.exec(`INSERT OR IGNORE INTO gatekeeper_join_grace VALUES ('gtk_1', ?, 9)`, gpick(devices))
				} else {
					n.exec(`DELETE FROM gatekeeper_join_grace WHERE device_id = ?`, gpick(devices))
				}
			}
		}
		if rd.IntN(3) == 0 {
			if rd.IntN(2) == 0 {
				n.exec(`INSERT OR IGNORE INTO gatekeeper_destinations VALUES ('gtk_1', 'device', ?, 'tcp', '443')`,
					devices[rd.IntN(len(devices))])
			} else {
				n.exec(`DELETE FROM gatekeeper_destinations WHERE target_id = ?`, devices[rd.IntN(len(devices))])
			}
		}
		// S-668: a restrict without a cause (the results that give the computed cause and the results that do not), and a
		// held verdict.
		switch rw.IntN(4) {
		case 0:
			n.exec(`INSERT INTO gatekeeper_verdicts VALUES ('gtk_1', ?, 'restrict', 'r', '', 1, 0, ?, 1)
				ON CONFLICT (gatekeeper_id, device_id) DO UPDATE SET state = excluded.state, result = excluded.result`,
				devices[rw.IntN(len(devices))], []string{"outside-scope", "applied", "last-owner", "ended", "dropped",
					"held"}[rw.IntN(6)])
		case 1:
			n.exec(`INSERT OR REPLACE INTO gatekeeper_held VALUES ('gtk_1', ?, 1, 'r', '', 0)`, devices[rw.IntN(len(devices))])
		case 2:
			n.exec(`DELETE FROM gatekeeper_held WHERE device_id = ?`, devices[rw.IntN(len(devices))])
		}
		// The random rows (verdicts, destinations, exemptions) hide most restrictions: each third round has a device that
		// the gatekeeper restricts, by turns with a verdict and with the mode required.
		if round%3 == 0 {
			restrictInOracle(n, managed[round/3%len(managed)], groups[round%len(groups)], round)
		}
		compareIdentityOracle(t, n, round)
		if round%3 == 0 {
			var c int
			if err := n.db.QueryRow(`SELECT count(*) FROM restricted_devices r JOIN devices d ON d.id = r.device_id
				WHERE d.consent_restricted_ms IS NULL AND d.state = 'active' AND d.id = ?`,
				managed[round/3%len(managed)]).Scan(&c); err != nil {
				t.Fatal(err)
			}
			if c != 1 {
				t.Errorf("round %d: the gatekeeper does not restrict the device", round)
			}
		}
	}
}

// restrictInOracle changes the state so that only the gatekeeper gtk_1 restricts the active device dev, a member of
// the group: by turns with a row, with the mode required and no verdict, and with the mode required and a restrict that
// gave no cause (S-668).
func restrictInOracle(n *adminNet, dev, group string, round int) {
	n.exec(`UPDATE groups SET deleted_ms = NULL, name = ? WHERE id = ?`, fmt.Sprintf("r%d", round), group)
	n.exec(`UPDATE devices SET state = 'active', consent_restricted_ms = NULL WHERE id = ?`, dev)
	n.exec(`INSERT OR IGNORE INTO device_groups VALUES (?, ?)`, dev, group)
	for _, q := range []string{`DELETE FROM workload_instances WHERE device_id = ?`,
		`DELETE FROM gatekeeper_destinations WHERE target_id = ?`, `DELETE FROM device_exemptions WHERE device_id = ?`,
		`DELETE FROM gatekeeper_verdicts WHERE device_id = ?`, `DELETE FROM gatekeeper_join_grace WHERE device_id = ?`,
		`DELETE FROM device_restrictions WHERE device_id = ?`, `DELETE FROM gatekeeper_held WHERE device_id = ?`} {
		n.exec(q, dev)
	}
	mode := "required"
	switch round / 3 % 3 {
	case 0:
		mode = "verdict"
		n.exec(`INSERT INTO device_restrictions VALUES (?, 'gtk_1', 'verdict', 1, 0, 'r', '')`, dev)
	case 1:
		n.exec(`INSERT INTO gatekeeper_verdicts VALUES ('gtk_1', ?, 'restrict', 'r', '', 1, 0, 'outside-scope', 1)`, dev)
	}
	n.exec(`UPDATE gatekeepers SET scope_id = ?, mode = ?, paused_ms = NULL, required_stopped_ms = NULL`, group, mode)
}

// compareIdentityOracle marks each subject and compares the set queries with statemodel.Entitlement.
func compareIdentityOracle(t *testing.T, n *adminNet, round int) {
	t.Helper()
	tx, err := n.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{`DELETE FROM identity_dirty`, `INSERT INTO identity_dirty SELECT id FROM devices`,
		`INSERT INTO identity_dirty SELECT id FROM tokens`, `INSERT INTO identity_dirty SELECT 'lease:' || id FROM nodes`,
		`INSERT INTO identity_dirty VALUES ('dev_gone'), ('tok_gone'), ('lease:nod_gone')`} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	got, err := identityCurrent(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	subjects, _ := column(ctx, tx, `SELECT subject_id FROM identity_dirty ORDER BY subject_id`)
	if len(got) != len(subjects) {
		t.Fatalf("round %d: %d subjects of the set queries, %d dirty", round, len(got), len(subjects))
	}
	for _, id := range subjects {
		e, err := statemodel.Entitlement(ctx, tx, id)
		now := got[id]
		if (err != nil) != (now.err != nil) {
			t.Errorf("round %d, %s: the error of Entitlement %v, of the set queries %v", round, id, err, now.err)
			continue
		}
		if err != nil {
			continue
		}
		if want := statemodel.IdentityFieldsOf(e); !proto.Equal(want, now.fields) {
			t.Errorf("round %d, %s: the set queries %v, the projection %v", round, id, now.fields, want)
		}
		if e != nil && e.GetKind() != statemodel.KindLease && e.GetMaxLifetimeMs() != now.lifetime {
			t.Errorf("round %d, %s: the lifetime %d, want %d", round, id, now.lifetime, e.GetMaxLifetimeMs())
		}
	}
}

// TestIdentityMigrationIndexes (plan 77 §6, F2): a node that migrates to 94 at a later index has the same state hash as
// a node that had it from the start, before and after the gate; a node from a snapshot (a copy of the state at an
// index) and a node that replays the log have the same state.
func TestIdentityMigrationIndexes(t *testing.T) {
	// Before the gate: changes of the identity columns (the triggers of a node with migration 94 fire).
	n := &identityNet{adminNet: newAdminNet(t)}
	n.bob = n.addUser("bob", "admin")
	n.ops = n.group("ops")
	prf := n.profile("kiosk", n.ops.Id)
	mustApply(t, n.apply(n.cs(ops(n.ops, prf, n.token("kiosk token", "profile", prf.Id, "auto", 0),
		&raftv1.SetDeviceGroups{DeviceId: n.bob.device, GroupIds: []string{n.ops.Id}}))))
	mustApply(t, n.apply(n.enroll("kiosk token", "kiosk-1", nil)))
	mustApply(t, n.apply(n.cs(ops(&raftv1.RenameDevice{DeviceId: n.bob.device, Name: "bob-pc"}))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetGroupMembers{GroupId: n.ops.Id, UserIds: []string{n.bob.user}}))))
	// The gate, and after it reductions.
	n.enableAll()
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetGroupMembers{GroupId: n.ops.Id}))))
	mustApply(t, n.apply(n.cs(ops(&raftv1.SetDeviceGroups{DeviceId: n.bob.device}))))
	mustApply(t, n.apply(n.enroll("kiosk token", "kiosk-2", nil)))
	if c := count(t, n.db, "identity_reductions"); c == 0 {
		t.Fatal("no reduction in the log")
	}
	// The index of the gate: the first entry after which the gate is recorded.
	gate := gateIndex(t, n)
	want, err := StateHash(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	if gate < 6 {
		t.Fatalf("the gate at entry %d: too few entries before it", gate)
	}
	for _, at := range []int{1, gate / 2, gate - 1} {
		t.Run(fmt.Sprintf("migration 94 after entry %d", at), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			old, err := store.OpenAt(ctx, path, store.KindState, 93) // the schema of 0.59
			if err != nil {
				t.Fatal(err)
			}
			m, err := New(old, n.m.cfg)
			if err != nil {
				t.Fatal(err)
			}
			before94 = true // the result of a node of 0.59 before the gate
			for i, data := range n.log[:at] {
				if _, err := m.Apply(ctx, uint64(i+1), 1, data); err != nil {
					before94 = false
					t.Fatal(err)
				}
			}
			before94 = false
			old.Close()
			up, err := store.Open(ctx, path, store.KindState) // migration 94
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()
			if m, err = New(up, n.m.cfg); err != nil {
				t.Fatal(err)
			}
			for i := at; i < len(n.log); i++ {
				if _, err := m.Apply(ctx, uint64(i+1), 1, n.log[i]); err != nil {
					t.Fatal(err)
				}
				if i+1 == gate-1 || i+1 == gate {
					a, _ := StateHash(ctx, up)
					b := replayHash(t, n, i+1)
					if a != b {
						t.Errorf("after entry %d: the state hash differs from a node with migration 94 from the start", i+1)
					}
				}
			}
			if got, _ := StateHash(ctx, up); got != want {
				t.Error("the state hash at the end differs")
			}
		})
	}
	t.Run("snapshot", func(t *testing.T) {
		for _, at := range []int{gate - 1, gate + 3, len(n.log) - 2} {
			path := filepath.Join(t.TempDir(), fmt.Sprintf("snap-%d.db", at))
			src := replayDB(t, n, at)
			if _, err := src.Exec(`VACUUM INTO ?`, path); err != nil {
				t.Fatal(err)
			}
			cp, err := store.Open(ctx, path, store.KindState)
			if err != nil {
				t.Fatal(err)
			}
			m, _ := New(cp, n.m.cfg)
			for i := at; i < len(n.log); i++ {
				if _, err := m.Apply(ctx, uint64(i+1), 1, n.log[i]); err != nil {
					t.Fatal(err)
				}
			}
			if got, _ := StateHash(ctx, cp); got != want {
				t.Errorf("a node from a snapshot at %d: the state hash differs", at)
			}
			cp.Close()
		}
	})
}

// gateIndex returns the index of the entry that enabled services/identity-cert (a replay).
func gateIndex(t *testing.T, n *identityNet) int {
	t.Helper()
	m, db := newFSM(t, n.m.cfg.NetworkFingerprint)
	for i, data := range n.log {
		if _, err := m.Apply(ctx, uint64(i+1), 1, data); err != nil {
			t.Fatal(err)
		}
		if identityGateOn(db) {
			return i + 1
		}
	}
	t.Fatal("the gate did not open")
	return 0
}

// replayDB returns a new state machine with the first k entries of the log.
func replayDB(t *testing.T, n *identityNet, k int) *sql.DB {
	t.Helper()
	m, db := newFSM(t, n.m.cfg.NetworkFingerprint)
	for i, data := range n.log[:k] {
		if _, err := m.Apply(ctx, uint64(i+1), 1, data); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func replayHash(t *testing.T, n *identityNet, k int) [32]byte {
	t.Helper()
	h, err := StateHash(ctx, replayDB(t, n, k))
	if err != nil {
		t.Fatal(err)
	}
	return h
}
