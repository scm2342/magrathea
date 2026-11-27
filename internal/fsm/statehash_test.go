package fsm

import (
	"path/filepath"
	"testing"

	"github.com/scm2342/magrathea/internal/store"
)

// TestStateHash (ADR-0042): the hash is the same after a copy of the database (VACUUM INTO, another file, other
// row IDs), does not depend on fsm_state, and changes with each value of a replicated table.
func TestStateHash(t *testing.T) {
	n := newAdminNet(t)
	mustApply(t, n.apply(n.credential(nil, nil, "password", "totp")))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("ops"), n.group("dev")), v2{stepUp: true})))
	h1, err := StateHash(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "copy.db")
	if _, err := n.db.Exec(`VACUUM INTO ?`, path); err != nil {
		t.Fatal(err)
	}
	cp, err := store.Open(ctx, path, store.KindState)
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	// Other row IDs: delete and insert again the groups in the copy, in another order.
	if _, err := cp.Exec(`CREATE TEMP TABLE g AS SELECT * FROM groups ORDER BY name DESC`); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Exec(`PRAGMA foreign_keys = OFF; DELETE FROM groups; INSERT INTO groups SELECT * FROM g; PRAGMA foreign_keys = ON`); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Exec(`UPDATE fsm_state SET applied_index = applied_index + 100`); err != nil {
		t.Fatal(err)
	}
	h2, err := StateHash(ctx, cp)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatal("the hash differs after a copy")
	}
	if _, err := cp.Exec(`UPDATE groups SET description = 'x' WHERE name = 'ops'`); err != nil {
		t.Fatal(err)
	}
	if h3, _ := StateHash(ctx, cp); h3 == h1 {
		t.Fatal("the hash does not change with a value")
	}
	if _, err := cp.Exec(`UPDATE groups SET description = '' WHERE name = 'ops'; INSERT INTO network_auth_methods SELECT id, 'webauthn' FROM networks`); err != nil {
		t.Fatal(err)
	}
	if h4, _ := StateHash(ctx, cp); h4 == h1 {
		t.Fatal("the hash does not change with a new row")
	}
}
