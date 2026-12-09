package store

import (
	"bytes"
	"database/sql"
	"testing"
)

// fixture makes a network with one node, one user and one profile.
func fixture(t *testing.T) *sql.DB {
	t.Helper()
	db, _ := open(t, KindState)
	k := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	must(t, db, `INSERT INTO networks (id, name, cidr4, cidr6, dns_zone, cert_version, created_ms) VALUES ('net_1', 'home', '10.87.0.0/16', 'fd00::/64', 'home.internal', 2, 1)`)
	must(t, db, `INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state, created_ms, credential_share_pubkey, strict_outbound, relay) VALUES ('nod_1', 'net_1', 'n1', 'voter', '10.87.0.1', 'fd00::1', ?, ?, 1, 'active', 1, NULL, 0, 0)`,
		k(1), k(2))
	must(t, db, `INSERT INTO users (id, network_id, login, display_name, email, kind, state, created_ms) VALUES ('usr_1', 'net_1', 'alice', 'Alice', NULL, 'local', 'active', 1)`)
	must(t, db, `INSERT INTO profiles (id, network_id, name, outage_budget_ms, bootstrap_lifetime_ms, approval_mode, lighthouse, relay, gateway, key_rotation_ms, max_replica_staleness_ms, strict_outbound, enroll_without_quorum, created_ms, deleted_ms) VALUES ('prf_1', 'net_1', 'server', 1, 1, 'auto', 0, 0, 0, 0, 0, 0, 0, 1, NULL)`)
	return db
}

func must(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func fails(t *testing.T, db *sql.DB, why, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err == nil {
		t.Errorf("accepted: %s", why)
	}
}

const insDevice = `INSERT INTO devices (id, network_id, name, owner_user_id, owner_profile_id, state, nebula_pubkey,
	signing_pubkey, signing_key_id, key_epoch, host_number, ip4, ip6, created_ms)
	VALUES (?1, 'net_1', ?2, ?3, ?4, ?5, ?6, ?7, substr(?7, 1, 16), 0, ?8, '', '', 1)`

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestDeviceConstraints(t *testing.T) {
	db := fixture(t)
	must(t, db, insDevice, "dev_1", "laptop", "usr_1", nil, "active", key(10), key(11), 16)
	// A user and a profile (release 0.21, question 195): the user is the owner, the profile gives the settings.
	must(t, db, insDevice, "dev_3", "office-pc", "usr_1", "prf_1", "active", key(30), key(31), 18)
	fails(t, db, "no owner", insDevice, "dev_2", "pc", nil, nil, "active", key(20), key(21), 17)
	fails(t, db, "unknown owner", insDevice, "dev_2", "pc", "usr_x", nil, "active", key(20), key(21), 17)
	fails(t, db, "unknown state", insDevice, "dev_2", "pc", "usr_1", nil, "deleted", key(20), key(21), 17)
	fails(t, db, "host number of a node", insDevice, "dev_2", "pc", "usr_1", nil, "active", key(20), key(21), 15)
	fails(t, db, "short key", insDevice, "dev_2", "pc", "usr_1", nil, "active", key(20)[:31], key(21), 17)
	fails(t, db, "same signing key", insDevice, "dev_2", "pc", "usr_1", nil, "active", key(20), key(11), 17)
	fails(t, db, "same name", insDevice, "dev_2", "laptop", "usr_1", nil, "active", key(20), key(21), 17)
	// A revoked device is a tombstone: its name can be used again.
	must(t, db, `UPDATE devices SET state = 'revoked' WHERE id = 'dev_1'`)
	must(t, db, insDevice, "dev_2", "laptop", nil, "prf_1", "pending", key(20), key(21), 17)
	fails(t, db, "unknown group", `INSERT INTO device_groups VALUES ('dev_2', 'grp_x')`)
}

func TestIPAllocationConstraints(t *testing.T) {
	db := fixture(t)
	must(t, db, insDevice, "dev_1", "laptop", "usr_1", nil, "active", key(10), key(11), 16)
	ins := `INSERT INTO ip_allocations VALUES ('net_1', ?, ?, ?, ?)`
	must(t, db, ins, 1, nil, "nod_1", nil)
	must(t, db, ins, 16, "dev_1", nil, nil)
	fails(t, db, "same host number", ins, 16, nil, nil, 99)
	fails(t, db, "device twice", ins, 17, "dev_1", nil, nil)
	fails(t, db, "device in node range", ins, 2, "dev_1", nil, nil)
	fails(t, db, "node in device range", ins, 20, nil, "nod_1", nil)
	fails(t, db, "free without reuse time", ins, 18, nil, nil, nil)
	fails(t, db, "held with reuse time", ins, 18, "dev_1", nil, 5)
	// Release: the holder goes, the reuse time comes.
	must(t, db, `UPDATE ip_allocations SET device_id = NULL, reuse_after_ms = 99 WHERE host_number = 16`)
}

func TestTokenConstraints(t *testing.T) {
	db := fixture(t)
	ins := `INSERT INTO tokens (id, network_id, hash, kind, user_id, profile_id, approval_mode, max_uses, uses, expires_ms, created_by, created_ms, revoked_ms, proof_pubkey) VALUES (?, 'net_1', ?, ?, ?, ?, 'auto', ?, ?, 10, 'usr_1', 1, NULL, NULL)`
	must(t, db, ins, "tok_1", key(1), "user", "usr_1", nil, 1, 0)
	must(t, db, ins, "tok_2", key(2), "profile", nil, "prf_1", 0, 50)
	fails(t, db, "same hash", ins, "tok_3", key(1), "user", "usr_1", nil, 1, 0)
	fails(t, db, "user token for a profile", ins, "tok_3", key(3), "user", nil, "prf_1", 1, 0)
	fails(t, db, "uses above max_uses", ins, "tok_3", key(3), "user", "usr_1", nil, 1, 2)
	must(t, db, `UPDATE tokens SET uses = 1 WHERE id = 'tok_1'`)
	fails(t, db, "use of a used single-use token", `UPDATE tokens SET uses = uses + 1 WHERE id = 'tok_1'`)
}

func TestRevisionConstraints(t *testing.T) {
	db := fixture(t)
	ins := `INSERT INTO revisions VALUES ('net_1', ?, ?, ?, ?, 1, NULL)`
	must(t, db, ins, 0, nil, key(1), nil)
	fails(t, db, "revision 1 without prev_hash", ins, 1, nil, key(2), nil)
	fails(t, db, "revision 1 without change set", ins, 1, nil, key(2), key(1))
	fails(t, db, "revision 0 twice", ins, 0, nil, key(3), nil)
	must(t, db, `INSERT INTO change_sets VALUES ('chg_1', 'net_1', 0, 'usr_1', 'applied', NULL, x'00', ?, 1, 2, NULL, NULL)`, key(9))
	must(t, db, ins, 1, "chg_1", key(2), key(1))
	fails(t, db, "change set in two revisions", ins, 2, "chg_1", key(3), key(2))
}

func TestGroupTombstones(t *testing.T) {
	db := fixture(t)
	ins := `INSERT INTO groups (id, network_id, name, description, created_ms, deleted_ms) VALUES (?, 'net_1', 'admins', '', 1, ?)`
	must(t, db, ins, "grp_1", nil)
	fails(t, db, "same name", ins, "grp_2", nil)
	must(t, db, `UPDATE groups SET deleted_ms = 5 WHERE id = 'grp_1'`)
	must(t, db, ins, "grp_2", nil)
	must(t, db, `INSERT INTO user_groups VALUES ('usr_1', 'grp_2')`)
	fails(t, db, "membership twice", `INSERT INTO user_groups VALUES ('usr_1', 'grp_2')`)
}

// TestDeviceKeySizes (migration 12, plan 28): a signing key is Ed25519 (32 bytes) or P-256 (65 bytes).
func TestDeviceKeySizes(t *testing.T) {
	db := fixture(t)
	p256 := bytes.Repeat([]byte{4}, 65)
	must(t, db, insDevice, "dev_1", "phone", "usr_1", nil, "active", key(10), p256, 16)
	fails(t, db, "64 bytes", insDevice, "dev_2", "pc", "usr_1", nil, "active", key(20), p256[:64], 17)
	fails(t, db, "33 bytes", insDevice, "dev_2", "pc", "usr_1", nil, "active", key(20), p256[:33], 17)
}
