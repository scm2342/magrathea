package store

import (
	"context"
	"database/sql"
	"fmt"
)

// Schema of the replicated state (plans/15). Rules:
//   - STRICT tables. Booleans are INTEGER 0 or 1. Times are Unix milliseconds (INTEGER, set by the leader).
//   - No defaults from the clock or from random values: FSM.Apply is deterministic (plans/07).
//   - Each entity row has network_id (question 6). Membership rows get it through their parents.
//   - Deleted entities that other data refers to stay as tombstones (deleted_ms, revoked state).
//   - The FSM checks the domain rules (names, reserved prefixes, roles). The schema checks the closed sets of
//     values and the references, as a second barrier.
var stateMigrations = []Migration{
	{Version: 1, Name: "phase 1 state", Up: execAll(
		// Raft bookkeeping. applied_index changes in the same transaction as the data of the entry.
		`CREATE TABLE fsm_state (
			id            INTEGER PRIMARY KEY CHECK (id = 1),
			applied_index INTEGER NOT NULL,
			applied_term  INTEGER NOT NULL
		) STRICT`,
		`INSERT INTO fsm_state (id, applied_index, applied_term) VALUES (1, 0, 0)`,
		// A rejected command changes no state, but the rejection is recorded (plans/15).
		`CREATE TABLE command_rejections (
			raft_index   INTEGER PRIMARY KEY,
			command_type INTEGER NOT NULL,
			version      INTEGER NOT NULL,
			signer       TEXT NOT NULL,
			reason       TEXT NOT NULL
		) STRICT`,

		`CREATE TABLE networks (
			id           TEXT PRIMARY KEY,
			name         TEXT NOT NULL UNIQUE,
			cidr4        TEXT NOT NULL,
			cidr6        TEXT NOT NULL,
			dns_zone     TEXT NOT NULL,
			cert_version INTEGER NOT NULL CHECK (cert_version = 2),
			created_ms   INTEGER NOT NULL
		) STRICT`,
		`CREATE TABLE network_auth_methods (
			network_id TEXT NOT NULL REFERENCES networks (id),
			method     TEXT NOT NULL CHECK (method IN ('password', 'totp', 'webauthn', 'recovery', 'oidc')),
			PRIMARY KEY (network_id, method)
		) STRICT`,

		`CREATE TABLE nodes (
			id            TEXT PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			name          TEXT NOT NULL,
			role          TEXT NOT NULL CHECK (role IN ('voter', 'nonvoter')),
			ip4           TEXT NOT NULL,
			ip6           TEXT NOT NULL,
			api_pubkey    BLOB NOT NULL UNIQUE CHECK (length(api_pubkey) = 32),
			tls_spki_hash BLOB NOT NULL CHECK (length(tls_spki_hash) = 32),
			credentials   INTEGER NOT NULL CHECK (credentials IN (0, 1)),
			state         TEXT NOT NULL CHECK (state IN ('active', 'removed')),
			created_ms    INTEGER NOT NULL,
			UNIQUE (network_id, name)
		) STRICT`,
		`CREATE TABLE node_endpoints (
			node_id  TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
			endpoint TEXT NOT NULL,
			PRIMARY KEY (node_id, endpoint)
		) STRICT`,
		`CREATE TABLE node_cas (
			fingerprint  BLOB PRIMARY KEY,
			network_id   TEXT NOT NULL REFERENCES networks (id),
			node_id      TEXT NOT NULL REFERENCES nodes (id),
			certificate  BLOB NOT NULL,
			not_after_ms INTEGER NOT NULL,
			state        TEXT NOT NULL CHECK (state IN ('active', 'retiring', 'removed', 'compromised'))
		) STRICT`,
		`CREATE INDEX node_cas_node ON node_cas (node_id)`,
		// signed is the complete sign.v1.Signed message (body and signatures, plans/16).
		`CREATE TABLE manifests (
			network_id TEXT NOT NULL REFERENCES networks (id),
			version    INTEGER NOT NULL CHECK (version >= 1),
			signed     BLOB NOT NULL,
			body_hash  BLOB NOT NULL CHECK (length(body_hash) = 32),
			PRIMARY KEY (network_id, version)
		) STRICT`,

		`CREATE TABLE users (
			id           TEXT PRIMARY KEY,
			network_id   TEXT NOT NULL REFERENCES networks (id),
			login        TEXT NOT NULL,
			display_name TEXT NOT NULL,
			email        TEXT,
			kind         TEXT NOT NULL CHECK (kind IN ('local', 'oidc')),
			state        TEXT NOT NULL CHECK (state IN ('invited', 'active', 'disabled')),
			created_ms   INTEGER NOT NULL,
			UNIQUE (network_id, login)
		) STRICT`,
		`CREATE TABLE user_roles (
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			role    TEXT NOT NULL,
			PRIMARY KEY (user_id, role)
		) STRICT`,
		`CREATE INDEX user_roles_role ON user_roles (role)`,
		// data is encrypted with the credential key (plans/07).
		`CREATE TABLE credentials (
			id             TEXT PRIMARY KEY,
			user_id        TEXT NOT NULL REFERENCES users (id),
			type           TEXT NOT NULL CHECK (type IN ('password', 'totp', 'webauthn', 'recovery')),
			data           BLOB NOT NULL,
			created_ms     INTEGER NOT NULL,
			last_totp_step INTEGER,
			used_recovery_codes INTEGER NOT NULL CHECK (used_recovery_codes >= 0) -- bit i-1: code i used
		) STRICT`,
		`CREATE INDEX credentials_user ON credentials (user_id)`,

		`CREATE TABLE groups (
			id          TEXT PRIMARY KEY,
			network_id  TEXT NOT NULL REFERENCES networks (id),
			name        TEXT NOT NULL,
			description TEXT NOT NULL,
			created_ms  INTEGER NOT NULL,
			deleted_ms  INTEGER
		) STRICT`,
		`CREATE UNIQUE INDEX groups_name ON groups (network_id, name) WHERE deleted_ms IS NULL`,
		`CREATE TABLE user_groups (
			user_id  TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			group_id TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
			PRIMARY KEY (user_id, group_id)
		) STRICT`,
		`CREATE INDEX user_groups_group ON user_groups (group_id)`,

		`CREATE TABLE profiles (
			id                       TEXT PRIMARY KEY,
			network_id               TEXT NOT NULL REFERENCES networks (id),
			name                     TEXT NOT NULL,
			outage_budget_ms         INTEGER NOT NULL CHECK (outage_budget_ms > 0),
			bootstrap_lifetime_ms    INTEGER NOT NULL CHECK (bootstrap_lifetime_ms > 0),
			approval_mode            TEXT NOT NULL
				CHECK (approval_mode IN ('auto', 'auto-restricted', 'approval', 'holding')),
			lighthouse               INTEGER NOT NULL CHECK (lighthouse IN (0, 1)),
			relay                    INTEGER NOT NULL CHECK (relay IN (0, 1)),
			gateway                  INTEGER NOT NULL CHECK (gateway IN (0, 1)),
			key_rotation_ms          INTEGER NOT NULL CHECK (key_rotation_ms >= 0),
			max_replica_staleness_ms INTEGER NOT NULL CHECK (max_replica_staleness_ms >= 0),
			strict_outbound          INTEGER NOT NULL CHECK (strict_outbound IN (0, 1)),
			enroll_without_quorum    INTEGER NOT NULL CHECK (enroll_without_quorum IN (0, 1)),
			created_ms               INTEGER NOT NULL,
			deleted_ms               INTEGER
		) STRICT`,
		`CREATE UNIQUE INDEX profiles_name ON profiles (network_id, name) WHERE deleted_ms IS NULL`,
		`CREATE TABLE profile_groups (
			profile_id TEXT NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
			group_id   TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
			PRIMARY KEY (profile_id, group_id)
		) STRICT`,

		// The owner is a user or a service profile (plans/01, plans/13). Revoked devices are tombstones; their
		// names can be used again.
		`CREATE TABLE devices (
			id               TEXT PRIMARY KEY,
			network_id       TEXT NOT NULL REFERENCES networks (id),
			name             TEXT NOT NULL,
			owner_user_id    TEXT REFERENCES users (id),
			owner_profile_id TEXT REFERENCES profiles (id),
			state            TEXT NOT NULL
				CHECK (state IN ('pending', 'quarantined', 'active', 'suspended', 'revoked')),
			nebula_pubkey    BLOB NOT NULL UNIQUE CHECK (length(nebula_pubkey) = 32),
			signing_pubkey   BLOB NOT NULL UNIQUE CHECK (length(signing_pubkey) = 32),
			signing_key_id   BLOB NOT NULL UNIQUE CHECK (length(signing_key_id) = 16), -- sign.KeyID: lookup of signed requests
			key_epoch        INTEGER NOT NULL CHECK (key_epoch >= 0),
			host_number      INTEGER NOT NULL CHECK (host_number >= 16),
			ip4              TEXT NOT NULL,
			ip6              TEXT NOT NULL,
			created_ms       INTEGER NOT NULL,
			CHECK ((owner_user_id IS NULL) <> (owner_profile_id IS NULL))
		) STRICT`,
		`CREATE UNIQUE INDEX devices_name ON devices (network_id, name) WHERE state <> 'revoked'`,
		`CREATE INDEX devices_state ON devices (network_id, state)`,
		`CREATE INDEX devices_owner_user ON devices (owner_user_id) WHERE owner_user_id IS NOT NULL`,
		`CREATE INDEX devices_owner_profile ON devices (owner_profile_id) WHERE owner_profile_id IS NOT NULL`,
		`CREATE TABLE device_groups (
			device_id TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
			group_id  TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
			PRIMARY KEY (device_id, group_id)
		) STRICT`,
		`CREATE INDEX device_groups_group ON device_groups (group_id)`,

		// IP allocation (plans/15): one row for each host number that was ever used. The IPv4 and IPv6 address
		// have the same host number. A row with holder NULL is free after reuse_after_ms (no early reuse).
		`CREATE TABLE ip_allocations (
			network_id     TEXT NOT NULL REFERENCES networks (id),
			host_number    INTEGER NOT NULL CHECK (host_number >= 1),
			device_id      TEXT REFERENCES devices (id),
			node_id        TEXT REFERENCES nodes (id),
			reuse_after_ms INTEGER,
			PRIMARY KEY (network_id, host_number),
			CHECK (device_id IS NULL OR node_id IS NULL),
			CHECK (device_id IS NULL OR host_number >= 16),
			CHECK (node_id IS NULL OR host_number <= 15),
			CHECK ((device_id IS NULL AND node_id IS NULL) = (reuse_after_ms IS NOT NULL))
		) STRICT`,
		`CREATE UNIQUE INDEX ip_allocations_device ON ip_allocations (device_id) WHERE device_id IS NOT NULL`,

		// Only the SHA-256 hash of a token value is stored (plans/03). max_uses 0 means no limit.
		`CREATE TABLE tokens (
			id            TEXT PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			hash          BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
			kind          TEXT NOT NULL CHECK (kind IN ('user', 'profile')),
			user_id       TEXT REFERENCES users (id),
			profile_id    TEXT REFERENCES profiles (id),
			approval_mode TEXT NOT NULL
				CHECK (approval_mode IN ('auto', 'auto-restricted', 'approval', 'holding')),
			max_uses      INTEGER NOT NULL CHECK (max_uses >= 0),
			uses          INTEGER NOT NULL CHECK (uses >= 0 AND (max_uses = 0 OR uses <= max_uses)),
			expires_ms    INTEGER NOT NULL,
			created_by    TEXT NOT NULL,
			created_ms    INTEGER NOT NULL,
			revoked_ms    INTEGER,
			CHECK ((kind = 'user' AND user_id IS NOT NULL AND profile_id IS NULL)
				OR (kind = 'profile' AND profile_id IS NOT NULL AND user_id IS NULL))
		) STRICT`,

		`CREATE TABLE policies (
			network_id TEXT PRIMARY KEY REFERENCES networks (id),
			text       TEXT NOT NULL,
			revision   INTEGER NOT NULL
		) STRICT`,

		// Change sets and approvals keep the complete signed messages (plans/16), so that each node can verify
		// them again.
		`CREATE TABLE change_sets (
			id             TEXT PRIMARY KEY,
			network_id     TEXT NOT NULL REFERENCES networks (id),
			base_revision  INTEGER NOT NULL,
			author_user_id TEXT NOT NULL REFERENCES users (id),
			state          TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'applied', 'rejected', 'expired')),
			effects_hash   BLOB,
			signed         BLOB NOT NULL,
			hash           BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
			created_ms     INTEGER NOT NULL,
			expires_ms     INTEGER NOT NULL
		) STRICT`,
		`CREATE INDEX change_sets_state ON change_sets (network_id, state)`,
		`CREATE TABLE change_set_approvals (
			change_set_id TEXT NOT NULL REFERENCES change_sets (id),
			user_id       TEXT NOT NULL REFERENCES users (id),
			decision      TEXT NOT NULL CHECK (decision IN ('approve', 'reject')),
			signed        BLOB NOT NULL,
			time_ms       INTEGER NOT NULL,
			PRIMARY KEY (change_set_id, user_id)
		) STRICT`,
		// Hash chain of revisions (plans/11). Revision 0 (InitNetwork) has no change set and no prev_hash.
		`CREATE TABLE revisions (
			network_id    TEXT NOT NULL REFERENCES networks (id),
			number        INTEGER NOT NULL CHECK (number >= 0),
			change_set_id TEXT UNIQUE REFERENCES change_sets (id),
			hash          BLOB NOT NULL CHECK (length(hash) = 32),
			prev_hash     BLOB CHECK (prev_hash IS NULL OR length(prev_hash) = 32),
			applied_ms    INTEGER NOT NULL,
			undo          BLOB, -- raft.v1.OperationList; NULL: revision 0, or an operation without an inverse
			PRIMARY KEY (network_id, number),
			CHECK ((number = 0) = (prev_hash IS NULL)),
			CHECK ((number = 0) = (change_set_id IS NULL))
		) STRICT`,

		// Issue log (replicated in batches, plans/02). Node certificates have no device.
		`CREATE TABLE issued_certs (
			fingerprint   BLOB PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			device_id     TEXT REFERENCES devices (id),
			node_id       TEXT NOT NULL REFERENCES nodes (id),
			kind          TEXT NOT NULL CHECK (kind IN ('bootstrap', 'operational')),
			not_before_ms INTEGER NOT NULL,
			not_after_ms  INTEGER NOT NULL CHECK (not_after_ms > not_before_ms),
			key_epoch     INTEGER NOT NULL CHECK (key_epoch >= 0) -- key epoch of the device; older epochs are blocked
		) STRICT`,
		`CREATE INDEX issued_certs_expiry ON issued_certs (network_id, not_after_ms)`,
		`CREATE INDEX issued_certs_device ON issued_certs (device_id) WHERE device_id IS NOT NULL`,
		`CREATE TABLE issued_cert_groups (
			fingerprint BLOB NOT NULL REFERENCES issued_certs (fingerprint) ON DELETE CASCADE,
			group_name  TEXT NOT NULL,
			PRIMARY KEY (fingerprint, group_name)
		) STRICT`,

		// node_id is not a reference: an event can name a node that was removed.
		`CREATE TABLE audit_events (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			time_ms    INTEGER NOT NULL,
			node_id    TEXT NOT NULL,
			actor      TEXT NOT NULL,
			action     TEXT NOT NULL,
			target     TEXT NOT NULL,
			details    BLOB
		) STRICT`,
		`CREATE INDEX audit_events_time ON audit_events (network_id, time_ms)`,

		`CREATE TABLE session_revocations (
			session_id TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			revoked_ms INTEGER NOT NULL,
			expires_ms INTEGER NOT NULL
		) STRICT`,
		`CREATE INDEX session_revocations_expiry ON session_revocations (expires_ms)`,
	)},
	// Release 0.2 (plans/19). The first migration after a release: migration 1 does not change any more (05).
	{Version: 2, Name: "change set version 2", Up: execAll(
		// After the first ApplyChangeSet version 2, the FSM refuses version 1 (no fallback to self-approval).
		`ALTER TABLE networks ADD COLUMN min_change_set_version INTEGER NOT NULL DEFAULT 1
			CHECK (min_change_set_version IN (1, 2))`,
	)},
	// Release 0.4 (plans/21): admin records of the overlay zone.
	{Version: 3, Name: "dns records", Up: execAll(
		`CREATE TABLE dns_records (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			type       TEXT NOT NULL CHECK (type IN ('A', 'AAAA', 'CNAME')),
			value      TEXT NOT NULL,
			ttl_s      INTEGER NOT NULL CHECK (ttl_s BETWEEN 1 AND 86400),
			created_ms INTEGER NOT NULL,
			UNIQUE (network_id, name, type, value)
		) STRICT`,
	)},
	// Release 0.6 (plans/23): the versions and features of the server nodes (the feature gate, question 97), and
	// the signatures of the voters for the manifest of an approved change set (the signature round).
	{Version: 4, Name: "cluster", Up: execAll(
		`CREATE TABLE node_versions (
			node_id        TEXT PRIMARY KEY REFERENCES nodes (id),
			binary_version TEXT NOT NULL,
			features       TEXT NOT NULL, -- sorted, one feature on each line
			reported_index INTEGER NOT NULL
		) STRICT`,
		`CREATE TABLE manifest_signatures (
			change_set_id TEXT NOT NULL REFERENCES change_sets (id),
			node_id       TEXT NOT NULL REFERENCES nodes (id),
			signature     BLOB NOT NULL, -- magrathea.sign.v1.Signature
			PRIMARY KEY (change_set_id, node_id)
		) STRICT`,
		// The credential key for each credential node (plans/07: credential nodes), sealed to its share key.
		`ALTER TABLE nodes ADD COLUMN credential_share_pubkey BLOB CHECK (length(credential_share_pubkey) = 32)`,
		`CREATE TABLE credential_key_shares (
			node_id           TEXT PRIMARY KEY REFERENCES nodes (id),
			credential_pubkey BLOB NOT NULL CHECK (length(credential_pubkey) = 32),
			sealed_key        BLOB NOT NULL,
			shared_by         TEXT NOT NULL REFERENCES nodes (id)
		) STRICT`,
		// 1: a credential node was removed or lost the setting; a credential node makes a new key (plans/07).
		`ALTER TABLE networks ADD COLUMN credential_rotation_due INTEGER NOT NULL DEFAULT 0
			CHECK (credential_rotation_due IN (0, 1))`,
		// The voter management (plans/23, questions 96 and 98).
		`ALTER TABLE networks ADD COLUMN voter_management TEXT NOT NULL DEFAULT 'manual'
			CHECK (voter_management IN ('manual', 'automatic'))`,
		`ALTER TABLE networks ADD COLUMN voter_target INTEGER NOT NULL DEFAULT 3 CHECK (voter_target IN (3, 5))`,
		// max_replica_staleness (plans/08 G3): 0 the outage budget of the profile, -1 off, else milliseconds.
		`ALTER TABLE networks ADD COLUMN max_replica_staleness_ms INTEGER NOT NULL DEFAULT 0
			CHECK (max_replica_staleness_ms = -1 OR max_replica_staleness_ms = 0 OR max_replica_staleness_ms >= 3600000)`,
		// Differences between the issue logs and the state (plans/02, question 99).
		`CREATE TABLE issue_anomalies (
			fingerprint    BLOB PRIMARY KEY,
			network_id     TEXT NOT NULL REFERENCES networks (id),
			source         TEXT NOT NULL CHECK (source IN ('content', 'observed')),
			node_id        TEXT NOT NULL REFERENCES nodes (id), -- content: the issuer; observed: the reporter
			device_id      TEXT,
			reason         TEXT NOT NULL,
			detected_index INTEGER NOT NULL,
			resolved_index INTEGER
		) STRICT`,
		// The IP pool leases of the nodes (plans/07): addresses that only this node gives to new devices.
		`CREATE TABLE ip_leases (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			host_number INTEGER NOT NULL CHECK (host_number >= 16),
			node_id     TEXT NOT NULL REFERENCES nodes (id),
			PRIMARY KEY (network_id, host_number)
		) STRICT`,
		`CREATE INDEX ip_leases_node ON ip_leases (node_id)`,
		// The staged rollout of a large change (plans/08 G7): one at a time.
		`CREATE TABLE rollouts (
			network_id  TEXT PRIMARY KEY REFERENCES networks (id),
			start_index INTEGER NOT NULL, -- the Raft index of the change
			revision    INTEGER NOT NULL,
			started_ms  INTEGER NOT NULL,
			canaries    TEXT NOT NULL,    -- host IDs, one on each line
			held        TEXT NOT NULL,    -- the other affected host IDs, one on each line
			state       TEXT NOT NULL CHECK (state IN ('canary', 'halted', 'done')),
			reason      TEXT NOT NULL DEFAULT ''
		) STRICT`,
		`CREATE TABLE canary_reports (
			start_index INTEGER NOT NULL,
			device_id   TEXT NOT NULL,
			ok          INTEGER NOT NULL CHECK (ok IN (0, 1)),
			reason      TEXT NOT NULL,
			PRIMARY KEY (start_index, device_id)
		) STRICT`,
		// The OTLP export of the server nodes (plans/12): empty is none.
		`ALTER TABLE networks ADD COLUMN otlp_endpoint TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE voter_recommendations (
			network_id      TEXT PRIMARY KEY REFERENCES networks (id),
			promote_node_id TEXT NOT NULL REFERENCES nodes (id),
			voter_node_id   TEXT REFERENCES nodes (id),
			reason          TEXT NOT NULL,
			since_ms        INTEGER NOT NULL,
			made_by         TEXT NOT NULL REFERENCES nodes (id)
		) STRICT`,
	)},
	// Release 0.7 (plans/24): routes to site networks through gateways (ADR-0016).
	{Version: 5, Name: "routes", Up: execAll(
		`CREATE TABLE routes (
			id               TEXT PRIMARY KEY,
			network_id       TEXT NOT NULL REFERENCES networks (id),
			name             TEXT NOT NULL,
			cidrs            TEXT NOT NULL, -- sorted, one CIDR on each line
			routed           INTEGER NOT NULL CHECK (routed IN (0, 1)),
			site_connections INTEGER NOT NULL CHECK (site_connections IN (0, 1)),
			created_ms       INTEGER NOT NULL,
			UNIQUE (network_id, name)
		) STRICT`,
		`CREATE TABLE route_gateways (
			route_id  TEXT NOT NULL REFERENCES routes (id) ON DELETE CASCADE,
			device_id TEXT NOT NULL REFERENCES devices (id),
			weight    INTEGER NOT NULL CHECK (weight BETWEEN 1 AND 100),
			PRIMARY KEY (route_id, device_id)
		) STRICT`,
		`CREATE INDEX route_gateways_device ON route_gateways (device_id)`,
	)},
	// Release 0.7 (plans/24): exit nodes and the offers of the profiles and groups (question 104).
	{Version: 6, Name: "exit nodes", Up: execAll(
		`CREATE TABLE exit_nodes (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			device_id  TEXT NOT NULL REFERENCES devices (id),
			created_ms INTEGER NOT NULL,
			UNIQUE (network_id, name)
		) STRICT`,
		`CREATE INDEX exit_nodes_device ON exit_nodes (device_id)`,
		`CREATE TABLE exit_offers (
			network_id          TEXT NOT NULL REFERENCES networks (id),
			target_kind         TEXT NOT NULL CHECK (target_kind IN ('profile', 'group')),
			target_id           TEXT NOT NULL,
			mode                TEXT NOT NULL CHECK (mode IN ('off', 'optional', 'default-on', 'required')),
			exit_node_ids       TEXT NOT NULL, -- sorted, one ID on each line; empty: none
			kill_switch         TEXT NOT NULL CHECK (kill_switch IN ('default', 'on', 'off')),
			block_local_network INTEGER NOT NULL CHECK (block_local_network IN (0, 1)),
			PRIMARY KEY (network_id, target_kind, target_id)
		) STRICT`,
	)},
	// Release 0.8 (plans/24): client settings in layers (ADR-0017), and the priority of the exit offers (question 107).
	{Version: 7, Name: "settings", Up: execAll(
		`CREATE TABLE settings (
			network_id TEXT NOT NULL REFERENCES networks (id),
			layer      TEXT NOT NULL CHECK (layer IN ('network', 'profile', 'group', 'device')),
			target_id  TEXT NOT NULL, -- empty for the layer network
			key        TEXT NOT NULL,
			value      TEXT NOT NULL, -- JSON; empty: no value in this layer
			rule       TEXT NOT NULL CHECK (rule IN ('', 'simple', 'advanced', 'locked')),
			priority   INTEGER NOT NULL,
			PRIMARY KEY (network_id, layer, target_id, key),
			CHECK (value <> '' OR rule <> '')
		) STRICT`,
		`ALTER TABLE exit_offers ADD COLUMN priority INTEGER NOT NULL DEFAULT 0`,
		// The last posture report of each device (question 109): informational only (ADR-0014).
		`CREATE TABLE device_postures (
			device_id       TEXT PRIMARY KEY REFERENCES devices (id),
			network_id      TEXT NOT NULL REFERENCES networks (id),
			node_id         TEXT NOT NULL REFERENCES nodes (id),
			reported_ms     INTEGER NOT NULL,
			custom_settings INTEGER NOT NULL CHECK (custom_settings IN (0, 1)),
			posture         BLOB NOT NULL -- magrathea.api.v1.Posture
		) STRICT`,
	)},
	// Release 0.9 (plans/25, ADR-0036): unmanaged devices with a plain Nebula, behind a gate of the network.
	{Version: 8, Name: "unmanaged devices", Up: execAll(
		// 0: off; else the maximum lifetime of their certificates.
		`ALTER TABLE networks ADD COLUMN unmanaged_max_lifetime_ms INTEGER NOT NULL DEFAULT 0
			CHECK (unmanaged_max_lifetime_ms >= 0)`,
		`CREATE TABLE unmanaged_devices (
			device_id         TEXT PRIMARY KEY REFERENCES devices (id),
			lifetime_ms       INTEGER NOT NULL CHECK (lifetime_ms > 0),
			issue_until_ms    INTEGER NOT NULL, -- the window of AuthorizeUnmanagedCertificate (0: none)
			issue_lifetime_ms INTEGER NOT NULL  -- the lifetime of that authorization
		) STRICT`,
	)},
	// Release 0.9.2 (plan 26, ADR-0037): the groups of the server nodes.
	{Version: 9, Name: "node groups", Up: execAll(
		`CREATE TABLE node_groups (
			node_id  TEXT NOT NULL REFERENCES nodes (id),
			group_id TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (node_id, group_id)
		) STRICT`,
		`CREATE INDEX node_groups_group ON node_groups (group_id)`,
	)},
	// Release 0.9.3 (plan 26, question 119): strict outbound rules for a server node.
	{Version: 10, Name: "node strict outbound", Up: execAll(
		`ALTER TABLE nodes ADD COLUMN strict_outbound INTEGER NOT NULL DEFAULT 0 CHECK (strict_outbound IN (0, 1))`,
	)},
	// Release 0.9.5 (plan 27, ADR-0038): subnet gateways and exit nodes on server nodes, behind a gate.
	{Version: 11, Name: "routing on server nodes", Up: execAll(
		`ALTER TABLE networks ADD COLUMN node_routing INTEGER NOT NULL DEFAULT 0 CHECK (node_routing IN (0, 1))`,
		`CREATE TABLE route_node_gateways (
			route_id TEXT NOT NULL REFERENCES routes (id) ON DELETE CASCADE,
			node_id  TEXT NOT NULL REFERENCES nodes (id),
			weight   INTEGER NOT NULL CHECK (weight BETWEEN 1 AND 100),
			PRIMARY KEY (route_id, node_id)
		) STRICT`,
		// An exit node on a device or on a server node: no foreign key refers to exit_nodes (the offers keep the IDs
		// as text), so the table can be made again.
		`CREATE TABLE exit_nodes_new (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			device_id  TEXT REFERENCES devices (id),
			created_ms INTEGER NOT NULL,
			node_id    TEXT REFERENCES nodes (id),
			UNIQUE (network_id, name),
			CHECK ((device_id IS NULL) <> (node_id IS NULL))
		) STRICT`,
		`INSERT INTO exit_nodes_new (id, network_id, name, device_id, created_ms)
			SELECT id, network_id, name, device_id, created_ms FROM exit_nodes`,
		`DROP TABLE exit_nodes`,
		`ALTER TABLE exit_nodes_new RENAME TO exit_nodes`,
		`CREATE INDEX exit_nodes_device ON exit_nodes (device_id)`,
		`CREATE INDEX exit_nodes_node ON exit_nodes (node_id)`,
	)},
	// Release 0.10 (plan 28, ADR-0039): a device signing key is Ed25519 (32 bytes) or P-256 (65 bytes, the Android
	// Keystore). Eight tables refer to devices, and a migration can not turn the foreign keys off in its
	// transaction; thus no new table: the procedure of SQLite for a less strict CHECK (lang_altertable, "making
	// other kinds of table schema changes") changes only the text of the schema. The rows stay as they are.
	{Version: 12, Name: "device keys p256", Up: looserCheck("devices",
		"CHECK (length(signing_pubkey) = 32)", "CHECK (length(signing_pubkey) IN (32, 65))")},
	// Release 0.12 (plans/29, question 133): the step-up of the critical changes: any, or only a passkey.
	{Version: 13, Name: "step-up policy", Up: execAll(
		`ALTER TABLE networks ADD COLUMN step_up_critical TEXT NOT NULL DEFAULT 'any' CHECK (step_up_critical IN ('any', 'webauthn'))`,
	)},
	// Release 0.13 (F34 of the security review): the devices that the disable of their owner suspended; the enable
	// of the owner makes them active again.
	{Version: 14, Name: "devices suspended with the owner", Up: execAll(
		`ALTER TABLE devices ADD COLUMN suspended_with_owner INTEGER NOT NULL DEFAULT 0 CHECK (suspended_with_owner IN (0, 1))`,
	)},
	// Release 0.14 (F08 and F20 of the security review): the seals of the recent entries and the single-use
	// credential changes (digest, time); the newest time is the high-water mark of the time of the commands.
	{Version: 15, Name: "envelope seals", Up: execAll(
		`CREATE TABLE envelope_seen (
			digest  BLOB PRIMARY KEY CHECK (length(digest) = 32),
			time_ms INTEGER NOT NULL
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX envelope_seen_time ON envelope_seen (time_ms)`,
	)},
	// Release 0.14 (F23 of the security review): the ratchet of the feature gate: the features that were enabled.
	{Version: 16, Name: "enabled features", Up: execAll(
		`CREATE TABLE enabled_features (
			feature TEXT PRIMARY KEY
		) STRICT, WITHOUT ROWID`,
	)},
	// Release 0.14 (F21 of the security review): the public key from the token value; an enrollment needs its
	// signature.
	{Version: 17, Name: "token proof keys", Up: execAll(
		`ALTER TABLE tokens ADD COLUMN proof_pubkey BLOB CHECK (proof_pubkey IS NULL OR length(proof_pubkey) = 32)`,
	)},
	// Release 0.14 (F21 of the security review, question 150): the public keys of the passkeys in plain text; the
	// state machine checks the passkey assertions of approvals with them.
	{Version: 18, Name: "passkey keys", Up: func(ctx context.Context, tx *sql.Tx) error {
		if err := execAll(`CREATE TABLE passkey_keys (
			record_id     TEXT PRIMARY KEY REFERENCES credentials (id) ON DELETE CASCADE,
			user_id       TEXT NOT NULL REFERENCES users (id),
			credential_id BLOB NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 1 AND 1023),
			public_key    BLOB NOT NULL CHECK (length(public_key) BETWEEN 1 AND 1023)
		) STRICT`)(ctx, tx); err != nil {
			return err
		}
		// The policy webauthn-high: a passkey also for the risk class high.
		return looserCheck("networks", "CHECK (step_up_critical IN ('any', 'webauthn'))",
			"CHECK (step_up_critical IN ('any', 'webauthn', 'webauthn-high'))")(ctx, tx)
	}},
	// Release 0.14 (question 141): auth.step_up.each_change.
	{Version: 19, Name: "step-up for each change", Up: execAll(
		`ALTER TABLE networks ADD COLUMN step_up_each_change INTEGER NOT NULL DEFAULT 0 CHECK (step_up_each_change IN (0, 1))`,
	)},
	// Release 0.14 (F22, F36 of the security review): the hash chain of the audit log (internal/auditchain) and its
	// retention. The events from before the feature check/audit-chain have no number. audit_chain has the head of the
	// chain and the anchor: the number and the hash of the newest deleted event.
	{Version: 20, Name: "audit chain", Up: execAll(
		`ALTER TABLE audit_events ADD COLUMN seq INTEGER`,
		`ALTER TABLE audit_events ADD COLUMN prev_hash BLOB`,
		`ALTER TABLE audit_events ADD COLUMN hash BLOB`,
		`CREATE UNIQUE INDEX audit_events_seq ON audit_events (network_id, seq) WHERE seq IS NOT NULL`,
		`CREATE TABLE audit_chain (
			network_id  TEXT PRIMARY KEY REFERENCES networks (id),
			head_seq    INTEGER NOT NULL,
			head_hash   BLOB,
			anchor_seq  INTEGER NOT NULL DEFAULT 0,
			anchor_hash BLOB
		) STRICT`,
		`ALTER TABLE networks ADD COLUMN audit_retention_ms INTEGER NOT NULL DEFAULT 31536000000
			CHECK (audit_retention_ms >= 2592000000)`,
	)},
	// Release 0.14 (F11 of the security review, ADR-0047): the rotation of the CA of a node. since_ms: the time of
	// the entry that put the CA into the manifest (NULL: from the start of the node). ca_rotations: the proposed
	// manifests that wait for the signatures of the voters or of the root.
	{Version: 21, Name: "CA rotation", Up: execAll(
		`ALTER TABLE node_cas ADD COLUMN since_ms INTEGER`,
		`CREATE TABLE ca_rotations (
			node_id     TEXT PRIMARY KEY REFERENCES nodes (id),
			network_id  TEXT NOT NULL REFERENCES networks (id),
			next_ca     BLOB NOT NULL,
			manifest    BLOB NOT NULL, -- sign.v1.Signed: the body and the signatures of the proposal
			proposed_ms INTEGER NOT NULL
		) STRICT`,
		`CREATE TABLE ca_rotation_signatures (
			node_id   TEXT NOT NULL REFERENCES ca_rotations (node_id) ON DELETE CASCADE,
			voter_id  TEXT NOT NULL,
			signature BLOB NOT NULL, -- sign.v1.Signature
			PRIMARY KEY (node_id, voter_id)
		) STRICT`,
	)},
	// Release 0.14 (F11 of the security review, ADR-0048): the signatures of the vote keys of the voters, besides
	// those of their node keys.
	{Version: 22, Name: "vote keys", Up: execAll(
		`ALTER TABLE manifest_signatures ADD COLUMN vote_signature BLOB`,
		`ALTER TABLE ca_rotation_signatures ADD COLUMN vote_signature BLOB`,
	)},
	// Release 0.14 (F11c of the security review, ADR-0048): the rotation of the node keys. node_keys: the time of
	// the last rotation (no row: the keys are from the start of the node) and the pin before it, which the other
	// nodes accept for the overlap. key_rotations: a request of an admin, then the proposal of the node.
	{Version: 23, Name: "node key rotation", Up: execAll(
		`CREATE TABLE node_keys (
			node_id            TEXT PRIMARY KEY REFERENCES nodes (id),
			rotated_ms         INTEGER NOT NULL,
			prev_tls_spki_hash BLOB NOT NULL
		) STRICT`,
		`CREATE TABLE key_rotations (
			node_id      TEXT PRIMARY KEY REFERENCES nodes (id),
			network_id   TEXT NOT NULL REFERENCES networks (id),
			requested_ms INTEGER NOT NULL,
			keys         BLOB, -- sign.v1.Signed NodeKeys; NULL: requested, not proposed yet
			manifest     BLOB, -- sign.v1.Signed: the proposed manifest and its signatures
			proposed_ms  INTEGER
		) STRICT`,
		`CREATE TABLE key_rotation_signatures (
			node_id        TEXT NOT NULL REFERENCES key_rotations (node_id) ON DELETE CASCADE,
			voter_id       TEXT NOT NULL,
			signature      BLOB NOT NULL,
			vote_signature BLOB,
			PRIMARY KEY (node_id, voter_id)
		) STRICT`,
		`CREATE TABLE node_certs (
			node_id TEXT PRIMARY KEY REFERENCES nodes (id),
			signed  BLOB NOT NULL -- sign.v1.Signed NodeCert of the offline root for the current node key
		) STRICT`,
	)},
	// Release 0.14 (group E of the security review, ADR-0046): the age recipients of the encrypted backups, one
	// for each line; empty: no backup.
	{Version: 24, Name: "backup recipients", Up: execAll(
		`ALTER TABLE networks ADD COLUMN backup_recipients TEXT NOT NULL DEFAULT ''`,
	)},
	// Release 0.15 (ADR-0051, question 166): the server nodes that are Nebula relays (off by default).
	{Version: 25, Name: "relays", Up: execAll(
		`ALTER TABLE nodes ADD COLUMN relay INTEGER NOT NULL DEFAULT 0 CHECK (relay IN (0, 1))`,
	)},
	// Release 0.15 (plan 31, question 168): the fixed address of a single-use token (its host number); NULL: none.
	{Version: 26, Name: "token addresses", Up: execAll(
		`ALTER TABLE tokens ADD COLUMN host_number INTEGER CHECK (host_number IS NULL OR host_number >= 0)`,
	)},
	// Release 0.15 (plan 31, question 168): the revoked device that a token replaces; NULL: none.
	{Version: 27, Name: "token replaces", Up: execAll(
		`ALTER TABLE tokens ADD COLUMN replaces_device_id TEXT REFERENCES devices (id)`,
	)},
	// Release 0.15 (plan 31, question 172): an old endpoint of a node stays in the configurations until this time
	// (the time of the state); NULL: a current endpoint.
	{Version: 28, Name: "retired endpoints", Up: execAll(
		`ALTER TABLE node_endpoints ADD COLUMN retired_until_ms INTEGER`,
	)},
	// Release 0.16 (plans/23, question 174): the device features. The features of the last posture of each device
	// (one name per line), the settings of the quota and the grace period, and the phase of each device feature.
	{Version: 29, Name: "device features", Up: execAll(
		`ALTER TABLE device_postures ADD COLUMN features TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE networks ADD COLUMN device_feature_quota INTEGER NOT NULL DEFAULT 90
			CHECK (device_feature_quota BETWEEN 50 AND 100)`,
		`ALTER TABLE networks ADD COLUMN device_feature_grace_ms INTEGER NOT NULL DEFAULT 864000000
			CHECK (device_feature_grace_ms >= 86400000)`,
		`ALTER TABLE networks ADD COLUMN device_feature_step_ms INTEGER NOT NULL DEFAULT 0`,
		`CREATE TABLE device_features (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			feature     TEXT NOT NULL,
			phase       TEXT NOT NULL CHECK (phase IN ('waiting', 'notice', 'enabled')),
			held        INTEGER NOT NULL DEFAULT 0 CHECK (held IN (0, 1)),
			notice_ms   INTEGER NOT NULL DEFAULT 0,
			deadline_ms INTEGER NOT NULL DEFAULT 0,
			enabled_ms  INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (network_id, feature)
		) STRICT, WITHOUT ROWID`,
	)},
	// Release 0.17 (plans/29, questions 136, 145): auto-restricted and the expiry of pending devices. The end of the
	// restriction of a device (NULL: none), the time of its last change of state (0: created_ms), and the settings.
	{Version: 30, Name: "device lifecycle", Up: execAll(
		`ALTER TABLE devices ADD COLUMN restricted_until_ms INTEGER`,
		`ALTER TABLE devices ADD COLUMN state_since_ms INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE networks ADD COLUMN restricted_ms INTEGER NOT NULL DEFAULT 604800000
			CHECK (restricted_ms BETWEEN 3600000 AND 7776000000)`,
		`ALTER TABLE networks ADD COLUMN pending_expiry_ms INTEGER NOT NULL DEFAULT 2592000000
			CHECK (pending_expiry_ms >= 86400000)`,
		`ALTER TABLE networks ADD COLUMN restricted_for_users INTEGER NOT NULL DEFAULT 0
			CHECK (restricted_for_users IN (0, 1))`,
		`ALTER TABLE networks ADD COLUMN device_expiry_step_ms INTEGER NOT NULL DEFAULT 0`,
	)},
	// Release 0.17 (plans/29): the debug mode. The session of each device (until 0: none), the permission of a
	// profile for the admin, the switch of the network, and the queries with their answers (for one hour).
	{Version: 31, Name: "debug mode", Up: execAll(
		`ALTER TABLE devices ADD COLUMN debug_until_ms INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE devices ADD COLUMN debug_scopes TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE devices ADD COLUMN debug_mcp INTEGER NOT NULL DEFAULT 0 CHECK (debug_mcp IN (0, 1))`,
		`ALTER TABLE devices ADD COLUMN debug_time_ms INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE profiles ADD COLUMN debug_permitted INTEGER NOT NULL DEFAULT 0 CHECK (debug_permitted IN (0, 1))`,
		`ALTER TABLE networks ADD COLUMN debug_allowed INTEGER NOT NULL DEFAULT 1 CHECK (debug_allowed IN (0, 1))`,
		`CREATE TABLE debug_queries (
			id          TEXT PRIMARY KEY,
			network_id  TEXT NOT NULL REFERENCES networks (id),
			device_id   TEXT NOT NULL REFERENCES devices (id),
			user_id     TEXT NOT NULL REFERENCES users (id),
			scope       TEXT NOT NULL CHECK (scope IN ('state', 'network', 'logs', 'metrics')),
			level       TEXT NOT NULL,
			origin      TEXT NOT NULL,
			created_ms  INTEGER NOT NULL,
			answered_ms INTEGER NOT NULL DEFAULT 0,
			data        BLOB,
			error       TEXT NOT NULL DEFAULT ''
		) STRICT`,
	)},
	// Release 0.17 (plans/13, question 176): the removal of a user, a tombstone. The login moves into removed_login,
	// and login becomes the user ID: the login is free again without a rebuild of users (seven tables refer to it).
	{Version: 32, Name: "user removal", Up: execAll(
		`ALTER TABLE users ADD COLUMN deleted_ms INTEGER`,
		`ALTER TABLE users ADD COLUMN removed_login TEXT`,
	)},
	// Release 0.18 (ADR-0052): the signatures of the voters on the entitlements of the devices; the newest of each
	// voter for each device.
	{Version: 33, Name: "entitlements", Up: execAll(
		`CREATE TABLE entitlement_signatures (
			subject_id     TEXT NOT NULL,
			node_id        TEXT NOT NULL REFERENCES nodes (id),
			time_ms        INTEGER NOT NULL,
			valid_until_ms INTEGER NOT NULL,
			signed         BLOB NOT NULL, -- magrathea.sign.v1.Signed of an Entitlement
			PRIMARY KEY (subject_id, node_id)
		) STRICT`,
	)},
	// Release 0.18 (ADR-0052): the Nebula key of each server node, for the entitlement of its certificate.
	{Version: 34, Name: "node nebula keys", Up: execAll(
		`ALTER TABLE nodes ADD COLUMN nebula_pubkey BLOB CHECK (nebula_pubkey IS NULL OR length(nebula_pubkey) = 32)`,
	)},
	// Release 0.18 (S-01a, ADR-0052): the numbered issue log of each signer. The next number that the cluster
	// expects, the newest time of a line, the key of the last line (a rotation of the node keys); the lines after a
	// missing one; and the missing ranges with their anomaly.
	{Version: 35, Name: "numbered issue log", Up: execAll(
		`CREATE TABLE issue_log_nodes (
			node_id      TEXT PRIMARY KEY REFERENCES nodes (id),
			next_seq     INTEGER NOT NULL,
			last_time_ms INTEGER NOT NULL,
			api_pubkey   BLOB NOT NULL CHECK (length(api_pubkey) = 32)
		) STRICT`,
		`CREATE TABLE issue_log_ahead (
			node_id TEXT NOT NULL REFERENCES nodes (id),
			seq     INTEGER NOT NULL,
			time_ms INTEGER NOT NULL,
			PRIMARY KEY (node_id, seq)
		) STRICT, WITHOUT ROWID`,
		`CREATE TABLE issue_log_gaps (
			node_id  TEXT NOT NULL REFERENCES nodes (id),
			from_seq INTEGER NOT NULL,
			to_seq   INTEGER NOT NULL,
			missing  INTEGER NOT NULL,
			anomaly  BLOB NOT NULL, -- the key of the entry in issue_anomalies
			PRIMARY KEY (node_id, from_seq)
		) STRICT, WITHOUT ROWID`,
	)},
	// Release 0.19 (plan 33, question 206): which devices are connected. The switch of the network (default on), and
	// the newest observation of each device by each node (no history).
	{Version: 36, Name: "presence", Up: execAll(
		`ALTER TABLE networks ADD COLUMN presence INTEGER NOT NULL DEFAULT 1 CHECK (presence IN (0, 1))`,
		`CREATE TABLE device_presence (
			device_id TEXT NOT NULL REFERENCES devices (id),
			node_id   TEXT NOT NULL REFERENCES nodes (id),
			seen_ms   INTEGER NOT NULL,
			via       TEXT NOT NULL CHECK (via IN ('tunnel', 'api')),
			PRIMARY KEY (device_id, node_id)
		) STRICT, WITHOUT ROWID`,
	)},
	// Release 0.21 (plan 32 §11.1): the OIDC identity providers, their clients (the secret sealed to the credential
	// key), and the IdP account of a user.
	{Version: 37, Name: "idps", Up: execAll(
		`CREATE TABLE idps (
			id            TEXT PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			name          TEXT NOT NULL,
			issuer        TEXT NOT NULL,
			key_claim     TEXT NOT NULL,
			login_claim   TEXT NOT NULL,
			coupling      TEXT NOT NULL CHECK (coupling IN ('account', 'session', 'login-only')),
			insecure_http INTEGER NOT NULL CHECK (insecure_http IN (0, 1)),
			created_ms    INTEGER NOT NULL,
			UNIQUE (network_id, name),
			UNIQUE (network_id, issuer)
		) STRICT`,
		`CREATE TABLE idp_clients (
			idp_id    TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			kind      TEXT NOT NULL CHECK (kind IN ('browser', 'device', 'web')),
			client_id TEXT NOT NULL,
			auth      TEXT NOT NULL CHECK (auth IN ('none', 'secret')),
			secret    BLOB,
			PRIMARY KEY (idp_id, kind)
		) STRICT, WITHOUT ROWID`,
		`ALTER TABLE users ADD COLUMN idp_id TEXT REFERENCES idps (id)`,
		`ALTER TABLE users ADD COLUMN idp_key TEXT`,
		`CREATE UNIQUE INDEX users_idp_key ON users (idp_id, idp_key) WHERE idp_id IS NOT NULL`,
	)},
	// Release 0.21 (plan 32 §7.4): the identity rules (the text; the server nodes evaluate them).
	{Version: 38, Name: "identity rules", Up: execAll(
		`ALTER TABLE networks ADD COLUMN identity_rules TEXT NOT NULL DEFAULT ''`,
	)},
	// Release 0.21 (plan 32 §2.2, §2.9): the liveness settings of an IdP, and the IdP proof of each OIDC user (the
	// refresh token sealed to the credential key).
	{Version: 39, Name: "idp proofs", Up: execAll(
		`ALTER TABLE idps ADD COLUMN refresh_interval_ms INTEGER NOT NULL DEFAULT 3600000`,
		`ALTER TABLE idps ADD COLUMN browser_max_age_ms INTEGER NOT NULL DEFAULT 2592000000`,
		`ALTER TABLE idps ADD COLUMN auth_max_age_ms INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE idps ADD COLUMN unreachable_grace_ms INTEGER NOT NULL DEFAULT 86400000`,
		`ALTER TABLE idps ADD COLUMN unreachable_resume TEXT NOT NULL DEFAULT 'auto' CHECK (unreachable_resume IN ('auto', 'login'))`,
		`ALTER TABLE idps ADD COLUMN mass_refusal_percent INTEGER NOT NULL DEFAULT 20`,
		`ALTER TABLE idps ADD COLUMN mass_refusal_min INTEGER NOT NULL DEFAULT 5`,
		`ALTER TABLE idps ADD COLUMN logout_effect TEXT NOT NULL DEFAULT 'sessions' CHECK (logout_effect IN ('sessions', 'devices'))`,
		`ALTER TABLE idps ADD COLUMN max_idp_groups INTEGER NOT NULL DEFAULT 16`,
		`CREATE TABLE idp_proofs (
			user_id        TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
			idp_id         TEXT NOT NULL REFERENCES idps (id),
			client_kind    TEXT NOT NULL,
			refresh_token  BLOB,
			account_at_ms  INTEGER NOT NULL,
			seen_at_ms     INTEGER NOT NULL,
			auth_at_ms     INTEGER NOT NULL,
			lapse_reason   TEXT CHECK (lapse_reason IN ('refused', 'logout', 'max-age', 'rules', 'scim', 'restore', 'unreachable')),
			lapse_ms       INTEGER
		) STRICT, WITHOUT ROWID`,
	)},
	// Release 0.21 (plan 32 §2.4, question 182): the device state lapsed, with the mark for the resume.
	{Version: 40, Name: "lapsed devices", Up: func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE devices ADD COLUMN lapsed_with_owner INTEGER NOT NULL DEFAULT 0
			CHECK (lapsed_with_owner IN (0, 1))`); err != nil {
			return err
		}
		return looserCheck("devices", "CHECK (state IN ('pending', 'quarantined', 'active', 'suspended', 'revoked'))",
			"CHECK (state IN ('pending', 'quarantined', 'active', 'suspended', 'revoked', 'lapsed'))")(ctx, tx)
	}},
	// Release 0.21 (plan 32 §2.6): the refresher lease: one credential node at a time refreshes the tokens.
	{Version: 41, Name: "refresher lease", Up: execAll(
		`CREATE TABLE refresher_lease (
			network_id TEXT PRIMARY KEY REFERENCES networks (id),
			node_id    TEXT NOT NULL REFERENCES nodes (id),
			until_ms   INTEGER NOT NULL
		) STRICT, WITHOUT ROWID`,
	)},
	// Release 0.21 (plan 32 §11.6): the memberships of the rules (member, proposed, rejected), the values of the IdP
	// for each user (give groups from, after the filter), and the IdP-managed groups.
	{Version: 42, Name: "rule groups", Up: execAll(
		`CREATE TABLE rule_memberships (
			user_id  TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			group_id TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
			state    TEXT NOT NULL CHECK (state IN ('member', 'proposed', 'rejected')),
			since_ms INTEGER NOT NULL,
			PRIMARY KEY (user_id, group_id)
		) STRICT, WITHOUT ROWID`,
		`CREATE TABLE user_idp_values (
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			value   TEXT NOT NULL,
			PRIMARY KEY (user_id, value)
		) STRICT, WITHOUT ROWID`,
		`ALTER TABLE groups ADD COLUMN idp_id TEXT REFERENCES idps (id)`,
		`ALTER TABLE groups ADD COLUMN idp_value TEXT`,
		`CREATE UNIQUE INDEX groups_idp_value ON groups (idp_id, idp_value) WHERE idp_id IS NOT NULL AND deleted_ms IS NULL`,
	)},
	// Release 0.21 (plan 32 §2.8, question 195): a device of a user can also have a profile (its settings and groups).
	{Version: 43, Name: "device user and profile", Up: looserCheck("devices",
		"CHECK ((owner_user_id IS NULL) <> (owner_profile_id IS NULL))",
		"CHECK (owner_user_id IS NOT NULL OR owner_profile_id IS NOT NULL)")},
	// Release 0.22 (plan 32 §4.4): the attachments of the network to edges.
	{Version: 44, Name: "edge attachments", Up: execAll(
		`CREATE TABLE edge_attachments (
			public_url TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			relay_url  TEXT NOT NULL,
			spki       BLOB CHECK (spki IS NULL OR length(spki) = 32),
			created_ms INTEGER NOT NULL
		) STRICT, WITHOUT ROWID`,
	)},
	// Release 0.22 (plan 32 §12.3): the codes of the redirect through the edge, the logout tokens against a replay,
	// and the end of the sessions of a user at a logout.
	{Version: 45, Name: "web codes and logouts", Up: execAll(
		`CREATE TABLE oidc_web_codes (
			state_hash BLOB PRIMARY KEY CHECK (length(state_hash) = 32),
			idp_id     TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			sealed     BLOB NOT NULL,
			expires_ms INTEGER NOT NULL
		) STRICT, WITHOUT ROWID`,
		`CREATE TABLE logout_tokens (
			idp_id     TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			jti        TEXT NOT NULL,
			expires_ms INTEGER NOT NULL,
			PRIMARY KEY (idp_id, jti)
		) STRICT, WITHOUT ROWID`,
		`ALTER TABLE users ADD COLUMN sessions_after_ms INTEGER NOT NULL DEFAULT 0`,
	)},
	// Release 0.22 (plan 32 §5.2): the access requests without a credential (default off).
	{Version: 46, Name: "access requests", Up: execAll(
		`ALTER TABLE networks ADD COLUMN request_access INTEGER NOT NULL DEFAULT 0 CHECK (request_access IN (0, 1))`,
		`CREATE TABLE access_requests (
			id             TEXT PRIMARY KEY,
			network_id     TEXT NOT NULL REFERENCES networks (id),
			name           TEXT NOT NULL,
			nebula_pubkey  BLOB NOT NULL UNIQUE CHECK (length(nebula_pubkey) = 32),
			signing_pubkey BLOB NOT NULL UNIQUE CHECK (length(signing_pubkey) IN (32, 65)),
			enroll_body    BLOB NOT NULL,
			claimed_name   TEXT NOT NULL,
			claimed_email  TEXT NOT NULL,
			created_ms     INTEGER NOT NULL,
			expires_ms     INTEGER NOT NULL,
			denied_ms      INTEGER,
			device_id      TEXT REFERENCES devices (id)
		) STRICT`,
	)},
	// Release 0.23 (plan 32 §13.1): the SCIM token of an IdP (only its SHA-256).
	{Version: 47, Name: "scim tokens", Up: execAll(
		`CREATE TABLE scim_tokens (
			idp_id     TEXT PRIMARY KEY REFERENCES idps (id) ON DELETE CASCADE,
			token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
			created_ms INTEGER NOT NULL
		) STRICT`,
	)},
	// Release 0.23 (plan 32 §13.1): the SCIM users and groups, and the applied SCIM requests.
	{Version: 48, Name: "scim resources", Up: execAll(
		`CREATE TABLE scim_users (
			user_id    TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
			idp_id     TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			user_name  TEXT NOT NULL,
			active     INTEGER NOT NULL CHECK (active IN (0, 1)),
			created_ms INTEGER NOT NULL,
			updated_ms INTEGER NOT NULL
		) STRICT`,
		`CREATE INDEX scim_users_name ON scim_users (idp_id, user_name)`,
		`CREATE TABLE scim_groups (
			id           TEXT PRIMARY KEY,
			idp_id       TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			display_name TEXT NOT NULL,
			external_id  TEXT NOT NULL,
			created_ms   INTEGER NOT NULL,
			updated_ms   INTEGER NOT NULL,
			UNIQUE (idp_id, display_name)
		) STRICT`,
		`CREATE TABLE scim_members (
			group_id TEXT NOT NULL REFERENCES scim_groups (id) ON DELETE CASCADE,
			user_id  TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			PRIMARY KEY (group_id, user_id)
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX scim_members_user ON scim_members (user_id)`,
		`CREATE TABLE scim_requests (
			id         TEXT PRIMARY KEY,
			expires_ms INTEGER NOT NULL
		) STRICT`,
	)},
	// Release 0.23 (plan 32 §13.1): the mass brake of SCIM and the mark approve of an IdP-managed group.
	{Version: 49, Name: "scim mass brake", Up: execAll(
		`ALTER TABLE idps ADD COLUMN scim_mass_percent INTEGER NOT NULL DEFAULT 10`,
		`ALTER TABLE idps ADD COLUMN scim_mass_min INTEGER NOT NULL DEFAULT 20`,
		`ALTER TABLE idps ADD COLUMN scim_mass_window_ms INTEGER NOT NULL DEFAULT 3600000`,
		`ALTER TABLE groups ADD COLUMN idp_approve INTEGER NOT NULL DEFAULT 0 CHECK (idp_approve IN (0, 1))`,
		`CREATE TABLE scim_deactivations (
			idp_id  TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			at_ms   INTEGER NOT NULL
		) STRICT`,
		`CREATE INDEX scim_deactivations_at ON scim_deactivations (idp_id, at_ms)`,
		`CREATE TABLE scim_held (
			user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
			idp_id  TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			held_ms INTEGER NOT NULL
		) STRICT`,
	)},
	// Release 0.23.1 (S-05): the claim sub of the account of the IdP (back-channel logout).
	{Version: 50, Name: "idp subject", Up: execAll(
		`ALTER TABLE idp_proofs ADD COLUMN subject TEXT`,
		`CREATE INDEX idp_proofs_subject ON idp_proofs (idp_id, subject) WHERE subject IS NOT NULL`,
	)},
	// Release 0.24 (S-08, ADR-0057): the state of the guard of the signer of each node.
	{Version: 51, Name: "signer state", Up: execAll(
		`ALTER TABLE node_versions ADD COLUMN signer_state TEXT NOT NULL DEFAULT ''`,
	)},
	// Release 0.24 (S-16, ADR-0057): the limit for a new OIDC device of a user with a role, and the mark of an OIDC
	// device that no approver confirmed.
	{Version: 52, Name: "oidc role device", Up: execAll(
		`ALTER TABLE networks ADD COLUMN oidc_role_device TEXT NOT NULL DEFAULT 'role-waits'
			CHECK (oidc_role_device IN ('role-waits', 'device-waits', 'none'))`,
		`ALTER TABLE devices ADD COLUMN oidc_unconfirmed INTEGER NOT NULL DEFAULT 0 CHECK (oidc_unconfirmed IN (0, 1))`,
	)},
	// Release 0.25 (plan 34, ADR-0056): the live paths between the hosts, the reports of the devices and the history.
	{Version: 53, Name: "host paths", Up: execAll(
		`ALTER TABLE networks ADD COLUMN path_reports INTEGER NOT NULL DEFAULT 0 CHECK (path_reports IN (0, 1))`,
		`ALTER TABLE networks ADD COLUMN path_history_ms INTEGER NOT NULL DEFAULT 0 CHECK (path_history_ms >= 0)`,
		`CREATE TABLE host_paths (
			from_id  TEXT NOT NULL,
			to_id    TEXT NOT NULL,
			source   TEXT NOT NULL CHECK (source IN ('node', 'device')),
			seen_ms  INTEGER NOT NULL,
			kind     TEXT NOT NULL CHECK (kind IN ('direct', 'relay')),
			relay_id TEXT NOT NULL DEFAULT '',
			reporter TEXT NOT NULL,
			PRIMARY KEY (from_id, to_id, source, seen_ms)
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX host_paths_seen ON host_paths (seen_ms)`,
	)},
	// Release 0.28 (plan 35, ADR-0059): the idle limit and the confirmation limit. The network defaults (0: off), the
	// values of the users, the profiles and the devices (NULL: inherit, 0: off), the last confirmation of a device,
	// and the start of the limits (the time when the gate switched on; 0: not yet).
	{Version: 54, Name: "idle limits", Up: execAll(
		`ALTER TABLE networks ADD COLUMN idle_user_ms INTEGER NOT NULL DEFAULT 2592000000 CHECK (idle_user_ms >= 0)`,
		`ALTER TABLE networks ADD COLUMN idle_service_ms INTEGER NOT NULL DEFAULT 0 CHECK (idle_service_ms >= 0)`,
		`ALTER TABLE networks ADD COLUMN confirm_user_ms INTEGER NOT NULL DEFAULT 15552000000 CHECK (confirm_user_ms >= 0)`,
		`ALTER TABLE networks ADD COLUMN confirm_service_ms INTEGER NOT NULL DEFAULT 0 CHECK (confirm_service_ms >= 0)`,
		`ALTER TABLE networks ADD COLUMN idle_start_ms INTEGER NOT NULL DEFAULT 0 CHECK (idle_start_ms >= 0)`,
		`ALTER TABLE users ADD COLUMN idle_ms INTEGER CHECK (idle_ms >= 0)`,
		`ALTER TABLE users ADD COLUMN confirm_ms INTEGER CHECK (confirm_ms >= 0)`,
		`ALTER TABLE profiles ADD COLUMN idle_ms INTEGER CHECK (idle_ms >= 0)`,
		`ALTER TABLE profiles ADD COLUMN confirm_ms INTEGER CHECK (confirm_ms >= 0)`,
		`ALTER TABLE devices ADD COLUMN idle_ms INTEGER CHECK (idle_ms >= 0)`,
		`ALTER TABLE devices ADD COLUMN confirm_ms INTEGER CHECK (confirm_ms >= 0)`,
		`ALTER TABLE devices ADD COLUMN confirmed_ms INTEGER NOT NULL DEFAULT 0 CHECK (confirmed_ms >= 0)`,
	)},
	// Release 0.28 (plan 36): a relayed path of two hosts in the same underlay network (the hint "should be direct").
	{Version: 55, Name: "same lan", Up: execAll(
		`ALTER TABLE host_paths ADD COLUMN same_lan INTEGER NOT NULL DEFAULT 0 CHECK (same_lan IN (0, 1))`,
	)},
	// Release 0.33 (plan 41 §2.3, ADR-0068, ADR-0070 P-06): the webhook of the network (the secret sealed to the
	// credential key), its events (made by the state machine; the sender records their delivery), and the lease of
	// the sender (one credential node at a time).
	{Version: 56, Name: "webhooks", Up: execAll(
		`CREATE TABLE webhooks (
			network_id    TEXT PRIMARY KEY REFERENCES networks (id),
			url           TEXT NOT NULL,
			events        TEXT NOT NULL,
			sealed_secret BLOB NOT NULL,
			set_ms        INTEGER NOT NULL,
			sealed_url    BLOB NOT NULL
		) STRICT`,
		`CREATE TABLE webhook_events (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			kind       TEXT NOT NULL,
			time_ms    INTEGER NOT NULL,
			objects    TEXT NOT NULL,
			node_id    TEXT NOT NULL DEFAULT '',
			state      TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'delivered', 'failed')),
			done_ms    INTEGER
		) STRICT`,
		`CREATE INDEX webhook_events_state ON webhook_events (state, time_ms)`,
		`CREATE TABLE webhook_lease (
			network_id TEXT PRIMARY KEY REFERENCES networks (id),
			node_id    TEXT NOT NULL,
			until_ms   INTEGER NOT NULL
		) STRICT`,
	)},
	// Release 0.35 (plan 47 §3, §4, ADR-0077): the documents, their versions (each version that an acceptance names
	// stays), the records of the acceptances and the withdrawals, the restriction of a device (the gate) and the time
	// of the last step of the gate.
	{Version: 57, Name: "documents", Up: execAll(
		`CREATE TABLE documents (
			id              TEXT PRIMARY KEY,
			network_id      TEXT NOT NULL REFERENCES networks (id),
			kind            TEXT NOT NULL CHECK (kind IN ('acknowledgement')),
			type            TEXT NOT NULL,
			target          TEXT NOT NULL,
			required        INTEGER NOT NULL DEFAULT 0 CHECK (required IN (0, 1)),
			grace_ms        INTEGER NOT NULL CHECK (grace_ms > 0),
			accept_valid_ms INTEGER NOT NULL DEFAULT 0 CHECK (accept_valid_ms >= 0),
			version         INTEGER NOT NULL CHECK (version > 0),
			created_ms      INTEGER NOT NULL,
			retired_ms      INTEGER
		) STRICT`,
		`CREATE TABLE document_versions (
			document_id  TEXT NOT NULL REFERENCES documents (id),
			version      INTEGER NOT NULL CHECK (version > 0),
			hash         BLOB NOT NULL UNIQUE,
			title        TEXT NOT NULL,
			text         TEXT NOT NULL,
			published_ms INTEGER NOT NULL,
			enforced_ms  INTEGER,
			PRIMARY KEY (document_id, version)
		) STRICT`,
		`CREATE TABLE consent_records (
			id          INTEGER PRIMARY KEY,
			document_id TEXT NOT NULL REFERENCES documents (id),
			version     INTEGER NOT NULL,
			user_id     TEXT NOT NULL REFERENCES users (id),
			device_id   TEXT NOT NULL REFERENCES devices (id),
			action      TEXT NOT NULL CHECK (action IN ('accept', 'withdraw')),
			time_ms     INTEGER NOT NULL,
			recorded_ms INTEGER NOT NULL,
			acceptance  BLOB NOT NULL,
			FOREIGN KEY (document_id, version) REFERENCES document_versions (document_id, version)
		) STRICT`,
		`CREATE INDEX consent_records_user ON consent_records (user_id, document_id, time_ms)`,
		`ALTER TABLE devices ADD COLUMN consent_restricted_ms INTEGER`,
		`ALTER TABLE networks ADD COLUMN consent_step_ms INTEGER NOT NULL DEFAULT 0`,
	)},
	// Release 0.36 (plan 32 §2.11, question 349): oidc.local_credentials; a network of an older release keeps
	// permitted (as before), a new network gets refused from InitNetwork.
	{Version: 58, Name: "oidc local credentials", Up: execAll(
		`ALTER TABLE networks ADD COLUMN oidc_local_credentials TEXT NOT NULL DEFAULT 'permitted'
			CHECK (oidc_local_credentials IN ('refused', 'permitted'))`,
	)},
	// Release 0.37 (plan 44, ADR-0074): the automatic backups. The targets (the applied values; a new target that
	// waits is only in pending_activations), the changes that wait for the waiting time (generic: the object type),
	// the policy, and the time of the last BACKUP_STEP.
	{Version: 59, Name: "backup targets", Up: execAll(
		`CREATE TABLE backup_targets (
			id            TEXT PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			name          TEXT NOT NULL,
			kind          TEXT NOT NULL CHECK (kind IN ('spool', 's3', 'webdav')),
			config        BLOB NOT NULL,
			sealed_secret BLOB,
			state         TEXT NOT NULL CHECK (state IN ('active', 'credentials-missing')),
			set_ms        INTEGER NOT NULL,
			UNIQUE (network_id, name)
		) STRICT`,
		`CREATE TABLE pending_activations (
			network_id    TEXT NOT NULL REFERENCES networks (id),
			object_type   TEXT NOT NULL CHECK (object_type IN ('backup_target', 'backup_recipients')),
			object_id     TEXT NOT NULL,
			value         BLOB NOT NULL,
			previous      BLOB,
			until_ms      INTEGER NOT NULL,
			change_set_id TEXT NOT NULL,
			created_ms    INTEGER NOT NULL,
			PRIMARY KEY (network_id, object_type, object_id)
		) STRICT`,
		`ALTER TABLE networks ADD COLUMN backup_enabled INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE networks ADD COLUMN backup_interval_ms INTEGER NOT NULL DEFAULT 86400000`,
		`ALTER TABLE networks ADD COLUMN backup_max_age_ms INTEGER NOT NULL DEFAULT 172800000`,
		`ALTER TABLE networks ADD COLUMN backup_waiting_ms INTEGER NOT NULL DEFAULT 259200000`,
		`ALTER TABLE networks ADD COLUMN backup_step_ms INTEGER NOT NULL DEFAULT 0`,
	)},
	// Release 0.37 (plan 44 §3.5): the records of the uploads and of the checks of a second node (the newest good
	// upload of each target and the last 50 records), and the time of the last event backup.failed of a target.
	{Version: 60, Name: "backup records", Up: execAll(
		`CREATE TABLE backup_records (
			network_id       TEXT NOT NULL REFERENCES networks (id),
			target_id        TEXT NOT NULL,
			seq              INTEGER NOT NULL,
			kind             TEXT NOT NULL CHECK (kind IN ('upload', 'check')),
			result           TEXT NOT NULL CHECK (result IN ('ok', 'failed')),
			reason           TEXT NOT NULL DEFAULT '',
			revision         INTEGER NOT NULL,
			last_index       INTEGER NOT NULL,
			checkpoint_index INTEGER NOT NULL,
			time_ms          INTEGER NOT NULL,
			node_id          TEXT NOT NULL,
			object           TEXT NOT NULL DEFAULT '',
			size             INTEGER NOT NULL DEFAULT 0,
			sha256           BLOB,
			PRIMARY KEY (network_id, target_id, seq)
		) STRICT`,
		`ALTER TABLE backup_targets ADD COLUMN failed_event_ms INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE networks ADD COLUMN backup_run_ms INTEGER NOT NULL DEFAULT 0`,
	)},
	// Release 0.38 (ADR-0078, S-157): the public credential key of the network; the voters sign statements of it.
	{Version: 61, Name: "credential key", Up: execAll(
		`ALTER TABLE networks ADD COLUMN credential_pubkey BLOB`,
	)},
	// Release 0.38 (plan 50, ADR-0079): the approval requirements of each risk class (NULL: the rules of plans/19 and
	// the step-up settings), and a lowering that waits in pending_activations (the object type approvals).
	{Version: 62, Name: "approval requirements", Up: func(ctx context.Context, tx *sql.Tx) error {
		if err := looserCheck("pending_activations", "CHECK (object_type IN ('backup_target', 'backup_recipients'))",
			"CHECK (object_type IN ('backup_target', 'backup_recipients', 'approvals'))")(ctx, tx); err != nil {
			return err
		}
		return execAll(`ALTER TABLE networks ADD COLUMN approval_requirements BLOB`)(ctx, tx)
	}},
	// Release 0.39.2 (S-177): the newest seal time of each node; the time of the state is the time that a majority of
	// the active nodes reached. The row of the node "" is the floor: the time of the state when the gate opened.
	{Version: 63, Name: "seal times", Up: execAll(
		`CREATE TABLE seal_times (
			node_id TEXT PRIMARY KEY,
			time_ms INTEGER NOT NULL
		) STRICT, WITHOUT ROWID`,
	)},
	// Release 0.40 (plan 43 §8.4): the declarative configuration. The document of a change set that waits (its
	// approval checks it again), the last applied document of each object type (the drift), the proposers (step e)
	// and the managed scopes (step f).
	{Version: 64, Name: "configuration documents", Up: execAll(
		`ALTER TABLE change_sets ADD COLUMN document BLOB`,
		`ALTER TABLE change_sets ADD COLUMN proposer_id TEXT`,
		`CREATE TABLE config_documents (
			network_id    TEXT NOT NULL REFERENCES networks (id),
			type          TEXT NOT NULL,
			revision      INTEGER NOT NULL,
			document_hash BLOB NOT NULL CHECK (length(document_hash) = 32),
			origin        TEXT NOT NULL,
			section       BLOB NOT NULL,
			PRIMARY KEY (network_id, type)
		) STRICT`,
		`CREATE TABLE proposers (
			id          TEXT PRIMARY KEY,
			network_id  TEXT NOT NULL REFERENCES networks (id),
			name        TEXT NOT NULL,
			public_key  BLOB NOT NULL CHECK (length(public_key) = 32),
			key_id      TEXT NOT NULL UNIQUE,
			types       TEXT NOT NULL,
			created_by  TEXT NOT NULL REFERENCES users (id),
			created_ms  INTEGER NOT NULL,
			expires_ms  INTEGER NOT NULL,
			revoked_ms  INTEGER,
			UNIQUE (network_id, name)
		) STRICT`,
		`CREATE TABLE managed_scopes (
			network_id   TEXT NOT NULL REFERENCES networks (id),
			type         TEXT NOT NULL,
			proposer_ids TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (network_id, type)
		) STRICT`,
	)},
	// Release 0.40 (plan 47 §6.1, ADR-0077): the debug grant. The kind grant, the limits and the generator of a
	// version, the accepter and the end of a record (a device grant), and of a device: the admin who started its debug
	// session and when, and the end of the last session by the user (the pause).
	{Version: 65, Name: "debug grant", Up: func(ctx context.Context, tx *sql.Tx) error {
		if err := execAll(
			`ALTER TABLE document_versions ADD COLUMN limits BLOB`,
			`ALTER TABLE document_versions ADD COLUMN generator INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE consent_records ADD COLUMN accepter TEXT NOT NULL DEFAULT 'user'`,
			`ALTER TABLE consent_records ADD COLUMN end_ms INTEGER NOT NULL DEFAULT 0`,
			`CREATE INDEX consent_records_device ON consent_records (device_id, document_id, time_ms)`,
			`ALTER TABLE devices ADD COLUMN debug_admin_user_id TEXT`,
			`ALTER TABLE devices ADD COLUMN debug_admin_ms INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE devices ADD COLUMN debug_ended_ms INTEGER NOT NULL DEFAULT 0`,
		)(ctx, tx); err != nil {
			return err
		}
		return looserCheck("documents", "CHECK (kind IN ('acknowledgement'))",
			"CHECK (kind IN ('acknowledgement', 'grant'))")(ctx, tx)
	}},
	// Release 0.40 (plan 47 §5.2 to §5.5): the end of display of an announcement, and the own text of the admin before
	// the text of a generated document (the privacy notice, the notice before the full tunnel).
	{Version: 66, Name: "generated documents", Up: execAll(
		`ALTER TABLE documents ADD COLUMN display_until_ms INTEGER NOT NULL DEFAULT 0 CHECK (display_until_ms >= 0)`,
		`ALTER TABLE documents ADD COLUMN own_text TEXT`,
	)},
	// Release 0.40 (plan 47 §5.4): the signed body of an access request, the proof of the documents that the requester
	// accepted.
	{Version: 67, Name: "access request documents", Up: execAll(
		`ALTER TABLE access_requests ADD COLUMN enroll_signed BLOB`,
	)},
	// Release 0.40 (plan 43 §6): a change set of a proposer has no user as its author (change_sets.proposer_id).
	{Version: 68, Name: "proposer change sets", Up: looserCheck("change_sets",
		"author_user_id TEXT NOT NULL REFERENCES users (id)", "author_user_id TEXT REFERENCES users (id)")},
	// Release 0.40 (plan 47 §6.2, §6.3, question 423): the grants with a version for each device. The content of an
	// acceptance (the accepted roles or locks), and the first time that the gate saw the version of a device (the start
	// of its grace period).
	{Version: 69, Name: "device grants", Up: execAll(
		`ALTER TABLE consent_records ADD COLUMN content BLOB`,
		`CREATE TABLE device_grant_versions (
			device_id   TEXT NOT NULL REFERENCES devices (id),
			document_id TEXT NOT NULL REFERENCES documents (id),
			hash        BLOB NOT NULL CHECK (length(hash) = 32),
			since_ms    INTEGER NOT NULL,
			PRIMARY KEY (device_id, document_id)
		) STRICT`,
	)},
	// Release 0.40 (plan 47 §7.1, §7.2): the attestations. A role that is pending or lapsed is in role_states; it stays
	// in user_roles (the four-eyes count), and acting_roles leaves it out (the roles that act). The confirmations of
	// an access review.
	{Version: 70, Name: "attestations", Up: func(ctx context.Context, tx *sql.Tx) error {
		if err := execAll(
			`CREATE TABLE role_states (
				user_id  TEXT NOT NULL REFERENCES users (id),
				role     TEXT NOT NULL,
				state    TEXT NOT NULL CHECK (state IN ('pending', 'lapsed', 'review')),
				since_ms INTEGER NOT NULL,
				PRIMARY KEY (user_id, role)
			) STRICT`,
			`CREATE VIEW acting_roles AS SELECT r.user_id, r.role FROM user_roles r
				WHERE NOT EXISTS (SELECT 1 FROM role_states s WHERE s.user_id = r.user_id AND s.role = r.role)`,
			`CREATE TABLE access_confirmations (
				document_id  TEXT NOT NULL REFERENCES documents (id),
				version      INTEGER NOT NULL,
				user_id      TEXT NOT NULL REFERENCES users (id),
				roles        TEXT NOT NULL,
				confirmed_by TEXT NOT NULL REFERENCES users (id),
				time_ms      INTEGER NOT NULL,
				PRIMARY KEY (document_id, version, user_id)
			) STRICT`,
		)(ctx, tx); err != nil {
			return err
		}
		return looserCheck("documents", "CHECK (kind IN ('acknowledgement', 'grant'))",
			"CHECK (kind IN ('acknowledgement', 'grant', 'attestation'))")(ctx, tx)
	}},
	// Release 0.40 (plan 47 §7.2): the periods of an access review that the step closed (the lapse happens once for
	// each period).
	{Version: 71, Name: "access review periods", Up: execAll(
		`ALTER TABLE documents ADD COLUMN review_period INTEGER NOT NULL DEFAULT 0`,
	)},
	// Release 0.40 (plan 47 §7.4): the holder of each backup recipient, the last challenge and attestation.
	{Version: 72, Name: "backup keys", Up: execAll(
		`CREATE TABLE backup_keys (
			network_id     TEXT NOT NULL REFERENCES networks (id),
			recipient      TEXT NOT NULL,
			holder_user_id TEXT REFERENCES users (id),
			ciphertext     BLOB,
			code_hash      BLOB,
			challenge_ms   INTEGER NOT NULL DEFAULT 0,
			attested_ms    INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (network_id, recipient)
		) STRICT`,
	)},
	// Release 0.40 (S-218, SR-2026-12-09b): the time when a document became required (or when the period of an access
	// review changed): the grace period and the periods count from then.
	{Version: 73, Name: "document required time", Up: execAll(
		`ALTER TABLE documents ADD COLUMN required_ms INTEGER NOT NULL DEFAULT 0`,
	)},
	// Release 0.47 (plan 56, ADR-0085): the Kubernetes clusters and their scope (the namespaces with their groups and
	// short names). The name of a cluster is a reserved label of the zone; its profile has only its proxies.
	{Version: 74, Name: "kubernetes clusters", Up: execAll(
		`CREATE TABLE k8s_clusters (
			id              TEXT PRIMARY KEY,
			network_id      TEXT NOT NULL REFERENCES networks (id),
			name            TEXT NOT NULL,
			issuer          TEXT NOT NULL,
			jwks            BLOB NOT NULL,
			audience        TEXT NOT NULL CHECK (audience LIKE 'magrathea:%'),
			operator        TEXT NOT NULL,
			proxy_namespace TEXT NOT NULL,
			profile_id      TEXT NOT NULL UNIQUE REFERENCES profiles (id),
			name_template   TEXT NOT NULL CHECK (name_template IN ('{svc}.{ns}', '{ns}-{svc}', '{svc}')),
			zone_names      TEXT NOT NULL,
			max_services    INTEGER NOT NULL CHECK (max_services BETWEEN 1 AND 1000),
			publish         TEXT NOT NULL CHECK (publish IN ('auto', 'approval')),
			proxy_keys      TEXT NOT NULL CHECK (proxy_keys IN ('memory', 'secret')),
			created_ms      INTEGER NOT NULL,
			updated_ms      INTEGER NOT NULL,
			last_request_ms INTEGER NOT NULL DEFAULT 0,
			UNIQUE (network_id, name)
		) STRICT`,
		`CREATE TABLE k8s_namespaces (
			cluster_id  TEXT NOT NULL REFERENCES k8s_clusters (id) ON DELETE CASCADE,
			namespace   TEXT NOT NULL,
			short_names TEXT NOT NULL,
			PRIMARY KEY (cluster_id, namespace)
		) STRICT, WITHOUT ROWID`,
		`CREATE TABLE k8s_namespace_groups (
			cluster_id TEXT NOT NULL,
			namespace  TEXT NOT NULL,
			group_id   TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (cluster_id, namespace, group_id),
			FOREIGN KEY (cluster_id, namespace) REFERENCES k8s_namespaces (cluster_id, namespace) ON DELETE CASCADE
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX k8s_namespace_groups_group ON k8s_namespace_groups (group_id)`,
		// The publications (plan 56 §6): a Service, its groups and its names. The proxies are the devices of a
		// publication: the name and the address are reserved from the publication; the first enrollment of the proxy
		// makes the device (device_id).
		`CREATE TABLE k8s_publications (
			id                  TEXT PRIMARY KEY,
			cluster_id          TEXT NOT NULL REFERENCES k8s_clusters (id),
			namespace           TEXT NOT NULL,
			service             TEXT NOT NULL,
			service_uid         TEXT NOT NULL,
			service_account     TEXT NOT NULL,
			service_account_uid TEXT NOT NULL,
			ports               TEXT NOT NULL,
			replicas            INTEGER NOT NULL CHECK (replicas = 1),
			request             BLOB NOT NULL,
			created_ms          INTEGER NOT NULL,
			updated_ms          INTEGER NOT NULL,
			UNIQUE (cluster_id, namespace, service)
		) STRICT`,
		`CREATE TABLE k8s_publication_groups (
			publication_id TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
			group_id       TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (publication_id, group_id)
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX k8s_publication_groups_group ON k8s_publication_groups (group_id)`,
		`CREATE TABLE k8s_proxies (
			publication_id TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
			replica        INTEGER NOT NULL CHECK (replica >= 0),
			network_id     TEXT NOT NULL REFERENCES networks (id),
			name           TEXT NOT NULL,
			host_number    INTEGER NOT NULL CHECK (host_number >= 16),
			device_id      TEXT UNIQUE REFERENCES devices (id),
			token_hash     BLOB,
			pod            TEXT NOT NULL DEFAULT '',
			pod_uid        TEXT NOT NULL DEFAULT '',
			k8s_node       TEXT NOT NULL DEFAULT '',
			enrolled_ms    INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (publication_id, replica),
			UNIQUE (network_id, name),
			UNIQUE (network_id, host_number)
		) STRICT`,
		`CREATE TABLE k8s_names (
			network_id     TEXT NOT NULL REFERENCES networks (id),
			name           TEXT NOT NULL,
			publication_id TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
			kind           TEXT NOT NULL CHECK (kind IN ('template', 'short', 'zone')),
			approved       INTEGER NOT NULL CHECK (approved IN (0, 1)),
			PRIMARY KEY (network_id, name)
		) STRICT, WITHOUT ROWID`,
		`CREATE INDEX k8s_names_publication ON k8s_names (publication_id)`,
		// A request of the operator that needs the approval of a person (publish approval, a name directly in the zone):
		// an owner or admin approves it with a change set with the same PublishService.
		`CREATE TABLE k8s_pending (
			cluster_id TEXT NOT NULL REFERENCES k8s_clusters (id) ON DELETE CASCADE,
			namespace  TEXT NOT NULL,
			service    TEXT NOT NULL,
			request    BLOB NOT NULL,
			reason     TEXT NOT NULL CHECK (reason IN ('Pending', 'NamePending')),
			created_ms INTEGER NOT NULL,
			PRIMARY KEY (cluster_id, namespace, service)
		) STRICT, WITHOUT ROWID`,
	)},
	// S-332 of SR-2026-12-15: the iat of the token of the last enrollment of a proxy. A later enrollment needs a token
	// that is not older (the replay protection of the statement of the signer).
	{Version: 75, Name: "kubernetes token iat", Up: execAll(
		`ALTER TABLE k8s_proxies ADD COLUMN token_iat_ms INTEGER NOT NULL DEFAULT 0`,
	)},
	// Plan 57 step i: how the signer of each node keeps the wrapping key of its keys (the gate check/key-protection).
	{Version: 76, Name: "node key protection", Up: execAll(
		`ALTER TABLE node_versions ADD COLUMN key_protection TEXT NOT NULL DEFAULT ''`,
	)},
	// Release 0.50 (plan 58, ADR-0090): the WireGuard ranges and the gate of the WireGuard peers.
	{Version: 77, Name: "wireguard", Up: execAll(
		`ALTER TABLE networks ADD COLUMN wireguard_cidr4 TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE networks ADD COLUMN wireguard_cidr6 TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE networks ADD COLUMN wireguard_max_lifetime_ms INTEGER NOT NULL DEFAULT 0
			CHECK (wireguard_max_lifetime_ms BETWEEN 0 AND 7776000000)`,
		`ALTER TABLE networks ADD COLUMN wireguard_peers_per_user INTEGER NOT NULL DEFAULT 3
			CHECK (wireguard_peers_per_user BETWEEN 0 AND 100)`,
		// A bridge: its host, its pool (the index of its /24 and /64 in the ranges) and the address of its own Nebula
		// identity (ADR-0090). A deleted bridge keeps its row until pool_reuse_after_ms: its pool is not given again
		// before the old certificates and the quarantine of its peers end.
		`CREATE TABLE wireguard_bridges (
			id                  TEXT PRIMARY KEY,
			network_id          TEXT NOT NULL REFERENCES networks (id),
			name                TEXT NOT NULL,
			device_id           TEXT REFERENCES devices (id),
			node_id             TEXT REFERENCES nodes (id),
			endpoint            TEXT NOT NULL,
			dns_forward         INTEGER NOT NULL CHECK (dns_forward IN (0, 1)),
			pool                INTEGER NOT NULL CHECK (pool >= 0),
			host_number         INTEGER NOT NULL CHECK (host_number >= 16),
			public_key          TEXT NOT NULL DEFAULT '',
			nebula_pubkey       BLOB, -- the key of the bridge identity (RECORD_WIREGUARD_BRIDGE_KEYS)
			keys_ms             INTEGER NOT NULL DEFAULT 0, -- the time of the newest statement of the keys
			nebula_key_ms       INTEGER NOT NULL DEFAULT 0, -- the record of the current Nebula key (S-415: older blocked)
			rekey_ms            INTEGER NOT NULL DEFAULT 0, -- an admin asked for new keys (RekeyWireGuardBridge); 0: no
			key_changed_ms      INTEGER NOT NULL DEFAULT 0, -- the last change of the WireGuard key after the first key
			created_ms          INTEGER NOT NULL,
			deleted_ms          INTEGER,
			pool_reuse_after_ms INTEGER,
			CHECK ((device_id IS NULL) <> (node_id IS NULL)),
			CHECK ((deleted_ms IS NULL) = (pool_reuse_after_ms IS NULL))
		) STRICT`,
		`CREATE UNIQUE INDEX wireguard_bridges_name ON wireguard_bridges (network_id, name) WHERE deleted_ms IS NULL`,
		`CREATE UNIQUE INDEX wireguard_bridges_device ON wireguard_bridges (device_id)
			WHERE deleted_ms IS NULL AND device_id IS NOT NULL`,
		`CREATE UNIQUE INDEX wireguard_bridges_node ON wireguard_bridges (node_id)
			WHERE deleted_ms IS NULL AND node_id IS NOT NULL`,
		// The offers of the profiles and the groups (plan 58 §2): the bridges (one ID on each line), the groups of the
		// peers and the approval of new peers.
		`CREATE TABLE wireguard_offers (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			target_kind TEXT NOT NULL CHECK (target_kind IN ('profile', 'group')),
			target_id   TEXT NOT NULL,
			bridge_ids  TEXT NOT NULL CHECK (bridge_ids <> ''),
			groups      TEXT NOT NULL CHECK (groups IN ('none', 'inherit')),
			approval    TEXT NOT NULL CHECK (approval IN ('admin', 'none')),
			PRIMARY KEY (network_id, target_kind, target_id)
		) STRICT`,
		// The peers (plan 58 §2): not devices (the state model makes each device a Nebula host). host is the host
		// number in the pools of the bridge (2 to 254: .1 is the DNS of the bridge). A peer is pending, active or ended;
		// after end_ms it is ended too. The rows stay: a key is never used again, and the address of an ended peer
		// stays in quarantine.
		`CREATE TABLE wireguard_peers (
			id               TEXT PRIMARY KEY,
			network_id       TEXT NOT NULL REFERENCES networks (id),
			bridge_id        TEXT NOT NULL REFERENCES wireguard_bridges (id),
			name             TEXT NOT NULL,
			owner_user_id    TEXT REFERENCES users (id),
			owner_profile_id TEXT REFERENCES profiles (id),
			groups           TEXT NOT NULL CHECK (groups IN ('none', 'inherit')),
			by_offer         INTEGER NOT NULL CHECK (by_offer IN (0, 1)), -- a user added it: it needs the offer
			public_key       TEXT NOT NULL,
			key_by_frontend  INTEGER NOT NULL CHECK (key_by_frontend IN (0, 1)),
			host             INTEGER NOT NULL CHECK (host BETWEEN 2 AND 254),
			state            TEXT NOT NULL CHECK (state IN ('pending', 'active', 'ended')),
			created_ms       INTEGER NOT NULL,
			confirmed_ms     INTEGER NOT NULL,
			end_ms           INTEGER NOT NULL,
			ended_ms         INTEGER,
			seen_ms          INTEGER NOT NULL DEFAULT 0, -- the last handshake that the bridge reported (§6)
			consent_restricted_ms INTEGER, -- a required document of the owner is past its deadline (S-411)
			CHECK ((owner_user_id IS NULL) <> (owner_profile_id IS NULL)),
			CHECK ((state = 'ended') = (ended_ms IS NOT NULL))
		) STRICT`,
		`CREATE UNIQUE INDEX wireguard_peers_key ON wireguard_peers (network_id, public_key)`,
		`CREATE INDEX wireguard_peers_bridge ON wireguard_peers (bridge_id, host)`,
		`CREATE INDEX wireguard_peers_owner ON wireguard_peers (owner_user_id)`,
	)},
	// Release 0.51 (plan 59 §3, the gate k8s/names): the extra names of a publication with their sources and results,
	// the kinds of a namespace entry, the Gateway API switch, the limit of the names and the free labels.
	{Version: 78, Name: "kubernetes names", Up: func(ctx context.Context, tx *sql.Tx) error {
		if err := execAll(
			`ALTER TABLE k8s_clusters ADD COLUMN gateway_api TEXT NOT NULL DEFAULT 'off' CHECK (gateway_api IN ('off', 'on'))`,
			`ALTER TABLE k8s_clusters ADD COLUMN max_names INTEGER NOT NULL DEFAULT 500 CHECK (max_names BETWEEN 1 AND 10000)`,
			`ALTER TABLE k8s_clusters ADD COLUMN free_labels TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE k8s_namespaces ADD COLUMN kind TEXT NOT NULL DEFAULT 'services'
				CHECK (kind IN ('services', 'routes', 'controller'))`,
			`ALTER TABLE k8s_namespaces ADD COLUMN zone_names TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE k8s_namespaces ADD COLUMN wildcards TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE k8s_publications ADD COLUMN source_namespace TEXT NOT NULL DEFAULT ''`,
			// The source of an extra name (kind 'extra'); empty for the other kinds.
			`ALTER TABLE k8s_names ADD COLUMN source_kind TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE k8s_names ADD COLUMN source_namespace TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE k8s_names ADD COLUMN source_object TEXT NOT NULL DEFAULT ''`,
			// The result of each extra name of the last request of the operator (plan 59 §3.7).
			`CREATE TABLE k8s_name_results (
				publication_id   TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
				name             TEXT NOT NULL,
				source_kind      TEXT NOT NULL CHECK (source_kind IN ('service', 'route')),
				source_namespace TEXT NOT NULL,
				source_object    TEXT NOT NULL,
				result           TEXT NOT NULL CHECK (result IN ('applied', 'waiting', 'refused')),
				reason           TEXT NOT NULL,
				PRIMARY KEY (publication_id, name)
			) STRICT, WITHOUT ROWID`,
			// An approval of a person is for the name and the source namespace (plan 59 §3.6).
			`CREATE TABLE k8s_name_approvals (
				cluster_id       TEXT NOT NULL REFERENCES k8s_clusters (id) ON DELETE CASCADE,
				name             TEXT NOT NULL,
				source_namespace TEXT NOT NULL,
				approved_ms      INTEGER NOT NULL,
				PRIMARY KEY (cluster_id, name, source_namespace)
			) STRICT, WITHOUT ROWID`,
			// The names that wait for an approval: one request for each publication and source namespace.
			`CREATE TABLE k8s_pending_names (
				publication_id   TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
				source_namespace TEXT NOT NULL,
				request          BLOB NOT NULL,
				created_ms       INTEGER NOT NULL,
				PRIMARY KEY (publication_id, source_namespace)
			) STRICT, WITHOUT ROWID`,
		)(ctx, tx); err != nil {
			return err
		}
		return looserCheck("k8s_names", "CHECK (kind IN ('template', 'short', 'zone'))",
			"CHECK (kind IN ('template', 'short', 'zone', 'extra'))")(ctx, tx)
	}},
	// Release 0.51 (plan 61, ADR-0093): the services of a device: the gate, the offers, the services and their
	// identities (one for each service and host; not a row of devices, no signing key; R-02).
	{Version: 79, Name: "device services", Up: execAll(
		`ALTER TABLE networks ADD COLUMN device_services TEXT NOT NULL DEFAULT 'off'
			CHECK (device_services IN ('off', 'profiles', 'all'))`,
		// The offers of the profiles and the groups (plan 61 §4.2). own and lifetime_ms 0 only for a profile;
		// zone_names (one pattern on each line) only for a profile.
		`CREATE TABLE service_offers (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			target_kind TEXT NOT NULL CHECK (target_kind IN ('profile', 'group')),
			target_id   TEXT NOT NULL,
			own         INTEGER NOT NULL CHECK (own IN (0, 1)),
			max         INTEGER NOT NULL CHECK (max BETWEEN 1 AND 100),
			lifetime_ms INTEGER NOT NULL CHECK (lifetime_ms >= 0),
			approval    TEXT NOT NULL CHECK (approval IN ('admin', 'none')),
			zone_names  TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (network_id, target_kind, target_id),
			CHECK (target_kind = 'group' OR own = 0),
			CHECK (target_kind = 'profile' OR (zone_names = '' AND lifetime_ms > 0))
		) STRICT`,
		`CREATE TABLE service_offer_groups (
			network_id  TEXT NOT NULL,
			target_kind TEXT NOT NULL,
			target_id   TEXT NOT NULL,
			group_id    TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (network_id, target_kind, target_id, group_id),
			FOREIGN KEY (network_id, target_kind, target_id) REFERENCES service_offers (network_id, target_kind, target_id)
				ON DELETE CASCADE
		) STRICT, WITHOUT ROWID`,
		// The services (plan 61 §3). source admin: an admin defined it (§4.1); device: the request of its host (§4.3).
		// ports: the TCP ports, one on each line. end_ms 0: no end. A removed service keeps its row while the
		// addresses of its identities are held (the quota counts them, R-04).
		`CREATE TABLE services (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			source     TEXT NOT NULL CHECK (source IN ('admin', 'device')),
			ports      TEXT NOT NULL CHECK (ports <> ''),
			own        INTEGER NOT NULL DEFAULT 0 CHECK (own IN (0, 1)),
			state      TEXT NOT NULL CHECK (state IN ('pending', 'active', 'stopped', 'removed')),
			created_ms INTEGER NOT NULL,
			end_ms     INTEGER NOT NULL DEFAULT 0,
			removed_ms INTEGER,
			CHECK ((state = 'removed') = (removed_ms IS NOT NULL))
		) STRICT`,
		// The frontends name a service of an admin by its name.
		`CREATE UNIQUE INDEX services_admin_name ON services (network_id, name) WHERE source = 'admin' AND
			state <> 'removed'`,
		`CREATE TABLE service_groups (
			service_id TEXT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
			group_id   TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (service_id, group_id)
		) STRICT, WITHOUT ROWID`,
		// The names of a service directly in the zone (relative to the zone): the addresses of all its identities.
		`CREATE TABLE service_names (
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			service_id TEXT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
			PRIMARY KEY (network_id, name)
		) STRICT, WITHOUT ROWID`,
		// The identities (plan 61 §5): the device name (relative to the zone: <service>.<device> or
		// <service>.<device>.<login>), the address (ip_allocations holds it: a row without a device and a node) and
		// the Nebula key that the host signed. A removed identity keeps its row while its address is held.
		`CREATE TABLE service_identities (
			id            TEXT PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			service_id    TEXT NOT NULL REFERENCES services (id),
			device_id     TEXT NOT NULL REFERENCES devices (id),
			name          TEXT NOT NULL,
			host_number   INTEGER NOT NULL CHECK (host_number >= 16),
			nebula_pubkey BLOB,
			keys_ms       INTEGER NOT NULL DEFAULT 0, -- the time of the newest statement of the key
			nebula_key_ms INTEGER NOT NULL DEFAULT 0, -- the record of the current key: older certificates are blocked
			created_ms    INTEGER NOT NULL,
			removed_ms    INTEGER
		) STRICT`,
		`CREATE UNIQUE INDEX service_identities_name ON service_identities (network_id, name) WHERE removed_ms IS NULL`,
		`CREATE UNIQUE INDEX service_identities_host ON service_identities (service_id, device_id)
			WHERE removed_ms IS NULL`,
		`CREATE INDEX service_identities_device ON service_identities (device_id)`,
		// The identity of a certificate in the issue log of its host (plan 61 §5): a new key blocks the older
		// certificates of this identity only.
		`ALTER TABLE issued_certs ADD COLUMN subject_id TEXT`,
	)},
	// The requests of the hosts (plan 61 §4.3): the time of the last request (R-08: a request must be later) and the
	// applied requests of the current hour (R-04: the rate is in the state).
	{Version: 80, Name: "device service requests", Up: execAll(
		`CREATE TABLE service_requests (
			device_id   TEXT PRIMARY KEY REFERENCES devices (id),
			last_ms     INTEGER NOT NULL,
			window_ms   INTEGER NOT NULL,
			count       INTEGER NOT NULL CHECK (count >= 0)
		) STRICT, WITHOUT ROWID`,
	)},
	// The attachments of the document versions (plan 60 §3.1): in the hash of the version.
	{Version: 81, Name: "document attachments", Up: execAll(
		`CREATE TABLE document_attachments (
			document_id TEXT NOT NULL,
			version     INTEGER NOT NULL,
			position    INTEGER NOT NULL CHECK (position BETWEEN 0 AND 3),
			type        TEXT NOT NULL CHECK (type IN ('ca-certificate')),
			label       TEXT NOT NULL,
			content     BLOB NOT NULL CHECK (length(content) BETWEEN 1 AND 16384),
			PRIMARY KEY (document_id, version, position),
			FOREIGN KEY (document_id, version) REFERENCES document_versions (document_id, version)
		) STRICT, WITHOUT ROWID`,
	)},
	// The services of the devices of users (plan 61 §9): the lifetime that the host requested (0: the lifetime of the
	// offer), for the end at the approval and at a new start.
	{Version: 82, Name: "device service lifetime", Up: execAll(
		`ALTER TABLE services ADD COLUMN lifetime_ms INTEGER NOT NULL DEFAULT 0 CHECK (lifetime_ms >= 0)`,
	)},
	// S-442 (SR-2026-12-19): the names directly in the zone that a waiting service requested (one on each line). They
	// are not reserved: the approval checks them again and moves them to service_names.
	{Version: 83, Name: "device service pending names", Up: execAll(
		`ALTER TABLE services ADD COLUMN pending_names TEXT NOT NULL DEFAULT ''`,
	)},
	// Release 0.52 (plan 64 §7, ADR-0095): the identity of the caller for the backend, an option of a service of an
	// admin and of an offer (off by default).
	{Version: 84, Name: "service identity", Up: execAll(
		`ALTER TABLE services ADD COLUMN identity INTEGER NOT NULL DEFAULT 0 CHECK (identity IN (0, 1))`,
		`ALTER TABLE service_offers ADD COLUMN identity INTEGER NOT NULL DEFAULT 0 CHECK (identity IN (0, 1))`,
	)},
	// Release 0.53 (plan 65 §3.6): the closed windows of the anonymous reports, one row for each class (the cells that
	// the minimum group size permits, without devices and users). In the state and in the backups (S2-10).
	{Version: 85, Name: "report windows", Up: execAll(
		`CREATE TABLE report_windows (
			network_id   TEXT NOT NULL REFERENCES networks (id),
			day_ms       INTEGER NOT NULL,
			document_id  TEXT NOT NULL,
			version_hash BLOB NOT NULL,
			class        TEXT NOT NULL,
			payload      BLOB NOT NULL, -- raft.v1.ReportWindowClass
			retention_ms INTEGER NOT NULL CHECK (retention_ms > 0),
			PRIMARY KEY (network_id, day_ms, version_hash, class)
		) STRICT`,
	)},
	// Release 0.53 (plan 65 §4, R-12): the tickets of the reads of identified values, for the retention of the audit
	// log; the users see the tickets that name their devices.
	{Version: 86, Name: "report reads", Up: execAll(
		`CREATE TABLE report_reads (
			id          TEXT PRIMARY KEY,
			network_id  TEXT NOT NULL REFERENCES networks (id),
			user_id     TEXT NOT NULL,
			origin      TEXT NOT NULL,
			all_devices INTEGER NOT NULL CHECK (all_devices IN (0, 1)),
			classes     TEXT NOT NULL, -- separated by commas
			from_ms     INTEGER NOT NULL,
			to_ms       INTEGER NOT NULL,
			created_ms  INTEGER NOT NULL
		) STRICT`,
		`CREATE TABLE report_read_devices (
			read_id   TEXT NOT NULL REFERENCES report_reads (id) ON DELETE CASCADE,
			device_id TEXT NOT NULL,
			PRIMARY KEY (read_id, device_id)
		) STRICT`,
		`CREATE INDEX report_read_devices_device ON report_read_devices (device_id)`,
	)},
	// Release 0.53 (plan 65 §3.4, A2-20): the last report of a device to a node, with the presence of the device.
	{Version: 87, Name: "report presence", Up: execAll(
		`ALTER TABLE device_presence ADD COLUMN report_ms INTEGER NOT NULL DEFAULT 0`,
	)},
	// Release 0.53 (plan 65 §3.5, question 566): an owner requested the reports of a service device (the time; NULL:
	// no request).
	{Version: 88, Name: "service reporting", Up: execAll(
		`ALTER TABLE devices ADD COLUMN service_reporting_ms INTEGER`,
	)},
	// Release 0.54 (plan 66 §4, ADR-0097): the Services of a namespace entry whose backends get the identity of the
	// caller (names or patterns, separated by commas; empty: none).
	{Version: 89, Name: "k8s identity", Up: execAll(
		`ALTER TABLE k8s_namespaces ADD COLUMN identity TEXT NOT NULL DEFAULT ''`,
	)},
	// Release 0.55 (plan 68 §4.10, ADR-0099): the limits of the group layer (NULL: no value); the floor of the
	// transition of a device (question 602; 0: none); the time of the first confirmation by a login of the owner on
	// the device (question 605; 0: never); the start of the first network access of a device enrolled through an IdP
	// (auth_time, question 599; 0: its creation); the auth_time of the last IdP login of a user (SEC-15; NULL: a login
	// before the gate, 0: the IdP sent none).
	{Version: 90, Name: "session limit", Up: execAll(
		`ALTER TABLE groups ADD COLUMN idle_ms INTEGER CHECK (idle_ms >= 0)`,
		`ALTER TABLE groups ADD COLUMN confirm_ms INTEGER CHECK (confirm_ms >= 0)`,
		`ALTER TABLE devices ADD COLUMN confirm_floor_ms INTEGER NOT NULL DEFAULT 0 CHECK (confirm_floor_ms >= 0)`,
		`ALTER TABLE devices ADD COLUMN login_confirmed_ms INTEGER NOT NULL DEFAULT 0 CHECK (login_confirmed_ms >= 0)`,
		`ALTER TABLE devices ADD COLUMN access_from_ms INTEGER NOT NULL DEFAULT 0 CHECK (access_from_ms >= 0)`,
		`ALTER TABLE idp_proofs ADD COLUMN auth_time_ms INTEGER CHECK (auth_time_ms >= 0)`,
	)},
	// Release 0.57 (plan 70 §10a, questions 617 and 621): the limit of the devices of a user: the network default (0: no
	// limit), and the own value of a user (NULL: the default).
	{Version: 91, Name: "device limit", Up: execAll(
		`ALTER TABLE networks ADD COLUMN device_limit INTEGER NOT NULL DEFAULT 20 CHECK (device_limit >= 0)`,
		`ALTER TABLE users ADD COLUMN device_limit INTEGER CHECK (device_limit >= 0)`,
	)},
	// Release 0.57 (plan 71 §3, ADR-0101): the key of a service identity that signs only the purpose serviceid.
	{Version: 92, Name: "service signing key", Up: execAll(
		`ALTER TABLE service_identities ADD COLUMN signing_pubkey BLOB CHECK (length(signing_pubkey) = 32)`,
	)},
	// Release 0.58 (plan 73 §12, ADR-0102): the workload classes of dark services and their tokens. The instances of a
	// class are devices of its profile. The tokens are a separate table: the device enrollment never reads it (DR-4).
	{Version: 93, Name: "workload classes", Up: execAll(
		`CREATE TABLE workload_classes (
			id                      TEXT PRIMARY KEY,
			network_id              TEXT NOT NULL REFERENCES networks (id),
			name                    TEXT NOT NULL,
			profile_id              TEXT NOT NULL UNIQUE REFERENCES profiles (id),
			max_instances           INTEGER NOT NULL CHECK (max_instances BETWEEN 1 AND 1000),
			token_lifetime_ms       INTEGER NOT NULL CHECK (token_lifetime_ms > 0),
			identity                INTEGER NOT NULL CHECK (identity IN (0, 1)),
			state                   TEXT NOT NULL CHECK (state IN ('active', 'suspended')),
			k8s_cluster_id          TEXT REFERENCES k8s_clusters (id),
			k8s_namespace           TEXT NOT NULL DEFAULT '',
			k8s_service_account     TEXT NOT NULL DEFAULT '',
			k8s_service_account_uid TEXT NOT NULL DEFAULT '',
			created_ms              INTEGER NOT NULL,
			updated_ms              INTEGER NOT NULL,
			UNIQUE (network_id, name),
			CHECK ((k8s_cluster_id IS NULL) = (k8s_namespace = '') AND (k8s_namespace = '') = (k8s_service_account = '')
				AND (k8s_service_account = '') = (k8s_service_account_uid = ''))
		) STRICT`,
		`CREATE INDEX workload_classes_k8s ON workload_classes (k8s_cluster_id) WHERE k8s_cluster_id IS NOT NULL`,
		`CREATE TABLE workload_tokens (
			id           TEXT PRIMARY KEY,
			class_id     TEXT NOT NULL REFERENCES workload_classes (id) ON DELETE CASCADE,
			hash         BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
			proof_pubkey BLOB NOT NULL CHECK (length(proof_pubkey) = 32),
			instance     TEXT NOT NULL,
			max_uses     INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
			uses         INTEGER NOT NULL CHECK (uses BETWEEN 0 AND max_uses),
			expires_ms   INTEGER NOT NULL,
			created_by   TEXT NOT NULL,
			created_ms   INTEGER NOT NULL,
			revoked_ms   INTEGER
		) STRICT`,
		`CREATE INDEX workload_tokens_class ON workload_tokens (class_id)`,
		// Plan 73 step d: the instances of a class. Each one is a device of the profile of the class; the row goes when
		// the device is revoked (the name and the place in the maximum are free again; DR-1).
		`CREATE TABLE workload_instances (
			device_id   TEXT PRIMARY KEY REFERENCES devices (id),
			class_id    TEXT NOT NULL REFERENCES workload_classes (id),
			name        TEXT NOT NULL,
			keys        TEXT NOT NULL CHECK (keys IN ('memory', 'file', 'encrypted')),
			token_id    TEXT REFERENCES workload_tokens (id) ON DELETE SET NULL,
			-- The ServiceAccount mode: the last token (DR-2: a token not older than the last one for each instance).
			token_hash   BLOB CHECK (length(token_hash) = 32),
			token_iat_ms INTEGER NOT NULL DEFAULT 0,
			pod_uid      TEXT, -- the ServiceAccount mode: the pod of the last enrollment (S-625)
			enrolled_ms INTEGER NOT NULL,
			UNIQUE (class_id, name)
		) STRICT`,
		// S-625 of SR-2026-12-29: the pods of the instances that an admin revoked. The pod keeps its ServiceAccount
		// token; the enrollment refuses it. A pod UID is not used again: a new pod enrolls.
		`CREATE TABLE workload_revoked_pods (
			class_id   TEXT NOT NULL REFERENCES workload_classes (id) ON DELETE CASCADE,
			pod_uid    TEXT NOT NULL,
			revoked_ms INTEGER NOT NULL,
			PRIMARY KEY (class_id, pod_uid)
		) STRICT`,
	)},
	// Release 0.60 (plan 77 step b, ADR-0104 item 3, questions 651, 654, 660, 670): the reductions of the identity of
	// the callers. identity_dirty has the subjects that the current entry changed; the triggers write it, and the state
	// machine empties it before and after each entry (also before the gate), so it is empty in each snapshot and in
	// each state hash. The other tables change only after the gate services/identity-cert. identity_bounds: the largest
	// validity of a signature plus the largest lifetime of a certificate of the network ("device"; "unmanaged" with the
	// lifetime of an unmanaged device) at the last check, and the latest end of a certificate from a signature that the
	// state lost while the bound was larger (a signature that a voter overwrote, or a signature of a refused batch).
	{Version: 94, Name: "identity reductions", Up: execAll(
		`CREATE TABLE identity_reductions (
			subject_id TEXT NOT NULL,
			group_name TEXT NOT NULL, -- empty: the whole subject; host:<n>: a host number that left a lease
			since_ms   INTEGER NOT NULL,
			end_ms     INTEGER NOT NULL,
			PRIMARY KEY (subject_id, group_name)
		) STRICT`,
		`CREATE INDEX identity_reductions_end ON identity_reductions (end_ms)`,
		`CREATE TABLE identity_dirty (subject_id TEXT PRIMARY KEY) STRICT`,
		`CREATE TABLE identity_shadow (
			subject_id  TEXT PRIMARY KEY,
			fields      BLOB NOT NULL, -- magrathea.raft.v1.IdentityFields, deterministic
			lifetime_ms INTEGER NOT NULL CHECK (lifetime_ms >= 0)
		) STRICT`,
		`CREATE TABLE identity_bounds (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			kind        TEXT NOT NULL CHECK (kind IN ('device', 'unmanaged')),
			bound_ms    INTEGER NOT NULL CHECK (bound_ms >= 0),
			lost_end_ms INTEGER NOT NULL,
			PRIMARY KEY (network_id, kind)
		) STRICT`,
		`ALTER TABLE networks ADD COLUMN identity_cert_from_ms INTEGER`,
		// The triggers of plan 77 §4.2: column-scoped, they only insert subject IDs. net:<network> marks a change of a
		// setting of the bounds (identity_bounds).
		`CREATE TRIGGER identity_devices_insert AFTER INSERT ON devices BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END`,
		`CREATE TRIGGER identity_devices_delete AFTER DELETE ON devices BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.id); END`,
		`CREATE TRIGGER identity_devices_update AFTER UPDATE OF state, name, ip4, ip6, owner_user_id, owner_profile_id,
				nebula_pubkey, restricted_until_ms, consent_restricted_ms ON devices
			WHEN OLD.state IS NOT NEW.state OR OLD.name IS NOT NEW.name OR OLD.ip4 IS NOT NEW.ip4 OR OLD.ip6 IS NOT NEW.ip6
				OR OLD.owner_user_id IS NOT NEW.owner_user_id OR OLD.owner_profile_id IS NOT NEW.owner_profile_id
				OR OLD.nebula_pubkey IS NOT NEW.nebula_pubkey
				OR (OLD.restricted_until_ms IS NULL) IS NOT (NEW.restricted_until_ms IS NULL)
				OR (OLD.consent_restricted_ms IS NULL) IS NOT (NEW.consent_restricted_ms IS NULL)
			BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END`,
		`CREATE TRIGGER identity_users_login AFTER UPDATE OF login ON users WHEN OLD.login IS NOT NEW.login BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_user_id = NEW.id; END`,
		`CREATE TRIGGER identity_groups_update AFTER UPDATE OF name, deleted_ms ON groups
			WHEN OLD.name IS NOT NEW.name OR (OLD.deleted_ms IS NULL) IS NOT (NEW.deleted_ms IS NULL) BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT device_id FROM device_groups WHERE group_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT d.id FROM user_groups ug JOIN devices d ON d.owner_user_id = ug.user_id
				WHERE ug.group_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT d.id FROM profile_groups pg
				JOIN devices d ON d.owner_profile_id = pg.profile_id WHERE pg.group_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT t.id FROM profile_groups pg JOIN tokens t ON t.profile_id = pg.profile_id
				WHERE pg.group_id = NEW.id; END`,
		`CREATE TRIGGER identity_device_groups_insert AFTER INSERT ON device_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_device_groups_delete AFTER DELETE ON device_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		`CREATE TRIGGER identity_device_groups_update AFTER UPDATE ON device_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id), (NEW.device_id); END`,
		`CREATE TRIGGER identity_user_groups_insert AFTER INSERT ON user_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_user_id = NEW.user_id; END`,
		`CREATE TRIGGER identity_user_groups_delete AFTER DELETE ON user_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_user_id = OLD.user_id; END`,
		`CREATE TRIGGER identity_user_groups_update AFTER UPDATE ON user_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_user_id IN (OLD.user_id, NEW.user_id); END`,
		`CREATE TRIGGER identity_profile_groups_insert AFTER INSERT ON profile_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_profile_id = NEW.profile_id;
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens WHERE profile_id = NEW.profile_id; END`,
		`CREATE TRIGGER identity_profile_groups_delete AFTER DELETE ON profile_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_profile_id = OLD.profile_id;
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens WHERE profile_id = OLD.profile_id; END`,
		`CREATE TRIGGER identity_profile_groups_update AFTER UPDATE ON profile_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_profile_id IN (OLD.profile_id, NEW.profile_id);
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens WHERE profile_id IN (OLD.profile_id, NEW.profile_id); END`,
		`CREATE TRIGGER identity_networks_update AFTER UPDATE OF cidr4, cidr6, dns_zone ON networks
			WHEN OLD.cidr4 IS NOT NEW.cidr4 OR OLD.cidr6 IS NOT NEW.cidr6 OR OLD.dns_zone IS NOT NEW.dns_zone BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE network_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens WHERE network_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT 'lease:' || id FROM nodes WHERE network_id = NEW.id; END`,
		`CREATE TRIGGER identity_networks_bounds AFTER UPDATE OF max_replica_staleness_ms, unmanaged_max_lifetime_ms ON networks
			WHEN OLD.max_replica_staleness_ms IS NOT NEW.max_replica_staleness_ms
				OR OLD.unmanaged_max_lifetime_ms IS NOT NEW.unmanaged_max_lifetime_ms BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('net:' || NEW.id); END`,
		`CREATE TRIGGER identity_profiles_insert AFTER INSERT ON profiles BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('net:' || NEW.network_id); END`,
		`CREATE TRIGGER identity_profiles_delete AFTER DELETE ON profiles BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('net:' || OLD.network_id); END`,
		`CREATE TRIGGER identity_profiles_update AFTER UPDATE OF outage_budget_ms ON profiles
			WHEN OLD.outage_budget_ms IS NOT NEW.outage_budget_ms BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('net:' || NEW.network_id); END`,
		`CREATE TRIGGER identity_tokens_insert AFTER INSERT ON tokens BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END`,
		`CREATE TRIGGER identity_tokens_delete AFTER DELETE ON tokens BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.id); END`,
		`CREATE TRIGGER identity_tokens_update AFTER UPDATE OF kind, approval_mode, profile_id, revoked_ms, host_number,
				proof_pubkey ON tokens
			WHEN OLD.kind IS NOT NEW.kind OR OLD.approval_mode IS NOT NEW.approval_mode OR OLD.profile_id IS NOT NEW.profile_id
				OR OLD.revoked_ms IS NOT NEW.revoked_ms OR OLD.host_number IS NOT NEW.host_number
				OR OLD.proof_pubkey IS NOT NEW.proof_pubkey
			BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END`,
		`CREATE TRIGGER identity_ip_leases_insert AFTER INSERT ON ip_leases BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || NEW.node_id); END`,
		`CREATE TRIGGER identity_ip_leases_delete AFTER DELETE ON ip_leases BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || OLD.node_id); END`,
		`CREATE TRIGGER identity_ip_leases_update AFTER UPDATE OF node_id, host_number, network_id ON ip_leases BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || OLD.node_id), ('lease:' || NEW.node_id); END`,
		`CREATE TRIGGER identity_nodes_delete AFTER DELETE ON nodes BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || OLD.id); END`,
		`CREATE TRIGGER identity_nodes_update AFTER UPDATE OF state ON nodes WHEN OLD.state IS NOT NEW.state BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || NEW.id); END`,
		`CREATE TRIGGER identity_k8s_proxies_insert AFTER INSERT ON k8s_proxies WHEN NEW.device_id IS NOT NULL BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_k8s_proxies_delete AFTER DELETE ON k8s_proxies WHEN OLD.device_id IS NOT NULL BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		`CREATE TRIGGER identity_k8s_proxies_update AFTER UPDATE OF device_id ON k8s_proxies
			WHEN OLD.device_id IS NOT NEW.device_id BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT v FROM (SELECT OLD.device_id AS v UNION ALL SELECT NEW.device_id)
				WHERE v IS NOT NULL; END`,
		`CREATE TRIGGER identity_workload_instances_insert AFTER INSERT ON workload_instances BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_workload_instances_delete AFTER DELETE ON workload_instances BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
	)},
	// Release 0.60 (plan 77 §4.6, ADR-0104 item 4): the option identity: strict. A strict service gets the table of the
	// callers (with the key and the limit), never the mode certificate. k8s_namespaces: the names or patterns of the
	// Services (as identity).
	{Version: 95, Name: "identity strict", Up: execAll(
		`ALTER TABLE services ADD COLUMN identity_strict INTEGER NOT NULL DEFAULT 0 CHECK (identity_strict IN (0, 1))`,
		`ALTER TABLE service_offers ADD COLUMN identity_strict INTEGER NOT NULL DEFAULT 0
			CHECK (identity_strict IN (0, 1))`,
		`ALTER TABLE workload_classes ADD COLUMN identity_strict INTEGER NOT NULL DEFAULT 0
			CHECK (identity_strict IN (0, 1))`,
		`ALTER TABLE k8s_namespaces ADD COLUMN identity_strict TEXT NOT NULL DEFAULT ''`,
	)},
	// Release 0.60 (plan 77 §4.4, ADR-0104 item 5): the identity epoch. An entry replaces the reductions of its group
	// with since_ms before started_ms; it ends with the last of them
	// (at least one hour after its start). devices.identity_epoch: the largest epoch of the
	// device (NULL: none; never cleared). networks.identity_epoch_last: the last epoch number (an epoch number is never
	// used two times, also after the removal of its entry).
	{Version: 96, Name: "identity epochs", Up: execAll(
		`CREATE TABLE identity_epochs (
			network_id TEXT NOT NULL REFERENCES networks (id),
			epoch      INTEGER NOT NULL CHECK (epoch > 0),
			group_name TEXT NOT NULL,
			started_ms INTEGER NOT NULL,
			end_ms     INTEGER NOT NULL,
			PRIMARY KEY (network_id, epoch)
		) STRICT`,
		`CREATE INDEX identity_epochs_group ON identity_epochs (network_id, group_name, started_ms)`,
		`ALTER TABLE devices ADD COLUMN identity_epoch INTEGER CHECK (identity_epoch > 0)`,
		`ALTER TABLE networks ADD COLUMN identity_epoch_last INTEGER NOT NULL DEFAULT 0 CHECK (identity_epoch_last >= 0)`,
		`CREATE TRIGGER identity_devices_epoch AFTER UPDATE OF identity_epoch ON devices
			WHEN OLD.identity_epoch IS NOT NEW.identity_epoch BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END`,
	)},
	// Release 0.60 (plan 79 §4.1, §4.2, ADR-0105): the machine identities and the gatekeepers. The view
	// machine_identities has the identities of each kind; the server finds the key of a signed request in it, and a new
	// key is checked against it (no data moves: each kind keeps its table). The causes of a device: the consent column,
	// the rows of device_restrictions in the scope of their gatekeeper without an exemption, and the computed cause of a
	// new device in a required scope (restricted_devices). The view compares only values of the state
	// (networks.consent_step_ms), so each node gets the same result. The triggers of plan 77 §4.2 mark the devices whose
	// causes can change.
	{Version: 97, Name: "gatekeepers", Up: execAll(
		`CREATE TABLE gatekeepers (
			id                  TEXT PRIMARY KEY,
			network_id          TEXT NOT NULL REFERENCES networks (id),
			name                TEXT NOT NULL,
			public_key          BLOB NOT NULL CHECK (length(public_key) = 32),
			key_id              TEXT NOT NULL UNIQUE,
			scope_kind          TEXT NOT NULL CHECK (scope_kind IN ('group', 'profile')),
			scope_id            TEXT NOT NULL,
			mode                TEXT NOT NULL CHECK (mode IN ('verdict', 'required')),
			fresh_ms            INTEGER NOT NULL CHECK (fresh_ms > 0),
			grace_ms            INTEGER NOT NULL CHECK (grace_ms > 0),
			join_grace_ms       INTEGER NOT NULL CHECK (join_grace_ms >= 0),
			brake_count         INTEGER NOT NULL CHECK (brake_count > 0),
			brake_percent       INTEGER NOT NULL CHECK (brake_percent >= 0),
			window_count        INTEGER NOT NULL CHECK (window_count > 0),
			window_percent      INTEGER NOT NULL CHECK (window_percent >= 0),
			presence            INTEGER NOT NULL CHECK (presence IN (0, 1)),
			help                TEXT NOT NULL,
			created_by          TEXT,
			created_ms          INTEGER NOT NULL,
			expires_ms          INTEGER NOT NULL,
			revoked_ms          INTEGER,
			paused_ms           INTEGER,
			braked_ms           INTEGER,
			required_stopped_ms INTEGER,
			last_time_ms        INTEGER NOT NULL DEFAULT 0, -- the time of the last batch (question 663)
			required_from_ms    INTEGER, -- the start of the mode required
			expiry_alert_ms     INTEGER, -- the last alert before the expiry
			UNIQUE (network_id, name)
		) STRICT`,
		`CREATE TABLE gatekeeper_destinations (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			target_kind   TEXT NOT NULL CHECK (target_kind IN ('device', 'k8s-service')),
			target_id     TEXT NOT NULL,
			proto         TEXT NOT NULL CHECK (proto IN ('tcp', 'udp')),
			ports         TEXT NOT NULL, -- sorted, separated by commas
			PRIMARY KEY (gatekeeper_id, target_id, proto)
		) STRICT`,
		`CREATE TABLE gatekeeper_verdicts (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			device_id     TEXT NOT NULL,
			state         TEXT NOT NULL CHECK (state IN ('ok', 'restrict', 'pending')),
			reason        TEXT NOT NULL,
			text          TEXT NOT NULL,
			time_ms       INTEGER NOT NULL,
			end_ms        INTEGER NOT NULL,
			result        TEXT NOT NULL,
			changed_ms    INTEGER NOT NULL,
			PRIMARY KEY (gatekeeper_id, device_id)
		) STRICT`,
		`CREATE INDEX gatekeeper_verdicts_device ON gatekeeper_verdicts (device_id)`,
		`CREATE TABLE device_restrictions (
			device_id     TEXT NOT NULL,
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			cause         TEXT NOT NULL CHECK (cause IN ('verdict', 'missing')),
			since_ms      INTEGER NOT NULL,
			end_ms        INTEGER NOT NULL, -- 0: no end
			reason        TEXT NOT NULL,
			text          TEXT NOT NULL,
			PRIMARY KEY (device_id, gatekeeper_id)
		) STRICT`,
		`CREATE INDEX device_restrictions_gatekeeper ON device_restrictions (gatekeeper_id)`,
		`CREATE TABLE device_exemptions (
			device_id TEXT PRIMARY KEY,
			until_ms  INTEGER NOT NULL,
			by_user   TEXT NOT NULL,
			reason    TEXT NOT NULL,
			count_30d INTEGER NOT NULL CHECK (count_30d >= 0)
		) STRICT`,
		`CREATE TABLE gatekeeper_join_grace (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			device_id     TEXT NOT NULL,
			until_ms      INTEGER NOT NULL,
			PRIMARY KEY (gatekeeper_id, device_id)
		) STRICT`,
		`CREATE TABLE gatekeeper_restricts (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			device_id     TEXT NOT NULL,
			at_ms         INTEGER NOT NULL
		) STRICT`,
		`CREATE INDEX gatekeeper_restricts_time ON gatekeeper_restricts (gatekeeper_id, at_ms)`,
		`CREATE TABLE gatekeeper_held (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			device_id     TEXT NOT NULL,
			held_ms       INTEGER NOT NULL,
			reason        TEXT NOT NULL,
			text          TEXT NOT NULL,
			end_ms        INTEGER NOT NULL,
			PRIMARY KEY (gatekeeper_id, device_id)
		) STRICT`,
		`CREATE VIEW machine_identities (id, network_id, kind, name, key_id, public_key, expires_ms, revoked_ms) AS
			SELECT id, network_id, 'proposer', name, key_id, public_key, expires_ms, revoked_ms FROM proposers
			UNION ALL SELECT id, network_id, 'gatekeeper', name, key_id, public_key, expires_ms, revoked_ms FROM gatekeepers`,
		// The members of the scope of each gatekeeper that is not revoked: the group (directly, through the profile or
		// through the owner) or the profile (ADR-0105 item 2).
		`CREATE VIEW gatekeeper_members (gatekeeper_id, device_id) AS
			SELECT g.id, d.id FROM gatekeepers g JOIN devices d ON d.network_id = g.network_id AND d.owner_profile_id = g.scope_id
				WHERE g.revoked_ms IS NULL AND g.scope_kind = 'profile'
			UNION SELECT g.id, dg.device_id FROM gatekeepers g JOIN groups gr ON gr.id = g.scope_id AND gr.deleted_ms IS NULL
				JOIN device_groups dg ON dg.group_id = g.scope_id WHERE g.revoked_ms IS NULL AND g.scope_kind = 'group'
			UNION SELECT g.id, d.id FROM gatekeepers g JOIN groups gr ON gr.id = g.scope_id AND gr.deleted_ms IS NULL
				JOIN user_groups ug ON ug.group_id = g.scope_id JOIN devices d ON d.owner_user_id = ug.user_id
				WHERE g.revoked_ms IS NULL AND g.scope_kind = 'group'
			UNION SELECT g.id, d.id FROM gatekeepers g JOIN groups gr ON gr.id = g.scope_id AND gr.deleted_ms IS NULL
				JOIN profile_groups pg ON pg.group_id = g.scope_id JOIN devices d ON d.owner_profile_id = pg.profile_id
				WHERE g.revoked_ms IS NULL AND g.scope_kind = 'group'`,
		// The scope: the members without the devices that have no agent or carry traffic for other hosts, and without
		// the destinations for the repair (ADR-0105 item 2). A server node is never a device.
		`CREATE VIEW gatekeeper_scope (gatekeeper_id, device_id) AS
			SELECT m.gatekeeper_id, m.device_id FROM gatekeeper_members m
			WHERE NOT EXISTS (SELECT 1 FROM k8s_proxies x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM workload_instances x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM unmanaged_devices x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM route_gateways x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM exit_nodes x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM wireguard_bridges x WHERE x.device_id = m.device_id AND x.deleted_ms IS NULL)
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_destinations x JOIN gatekeepers xg ON xg.id = x.gatekeeper_id
					AND xg.revoked_ms IS NULL WHERE x.target_kind = 'device' AND x.target_id = m.device_id)`,
		`CREATE VIEW device_exempt (device_id) AS
			SELECT e.device_id FROM device_exemptions e JOIN devices d ON d.id = e.device_id
				JOIN networks n ON n.id = d.network_id WHERE e.until_ms > n.consent_step_ms`,
		// The causes of the gatekeepers in their scope, also of a device with an exemption: the rows (computed 0), and the
		// computed cause of a device of a required scope (1): it has no verdict, or its last verdict is a restrict that gave
		// no cause yet (outside-scope, carries-traffic, recorded, or the device left the scope with the cause; S-668). Not the
		// last owner device, a held verdict, and a verdict that ended or that a person dropped (gatekeeper_deadlines). Each
		// rule about the causes reads this view.
		`CREATE VIEW gatekeeper_causes (gatekeeper_id, device_id, computed) AS
			SELECT r.gatekeeper_id, r.device_id, 0 FROM device_restrictions r JOIN gatekeeper_scope s
				ON s.gatekeeper_id = r.gatekeeper_id AND s.device_id = r.device_id
			UNION ALL SELECT s.gatekeeper_id, s.device_id, 1 FROM gatekeeper_scope s JOIN gatekeepers g ON g.id = s.gatekeeper_id
				WHERE g.mode = 'required' AND g.paused_ms IS NULL AND g.required_stopped_ms IS NULL
				AND NOT EXISTS (SELECT 1 FROM device_restrictions r WHERE r.gatekeeper_id = g.id AND r.device_id = s.device_id)
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_verdicts v WHERE v.gatekeeper_id = g.id AND v.device_id = s.device_id
					AND (v.state <> 'restrict' OR v.result IN ('last-owner', 'ended', 'dropped')
						OR EXISTS (SELECT 1 FROM gatekeeper_held h WHERE h.gatekeeper_id = g.id AND h.device_id = s.device_id)))
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_join_grace j WHERE j.gatekeeper_id = g.id AND j.device_id = s.device_id)`,
		// The devices of a required scope that wait for a fresh ok, without a cause now: the cause missing comes after
		// deadline_ms (the last ok, or the end or the drop of a restrict, but not before the start of the mode: the creation,
		// the switch or the resume (S-669); plus the fresh time and the grace period).
		`CREATE VIEW gatekeeper_deadlines (gatekeeper_id, device_id, deadline_ms) AS
			SELECT g.id, v.device_id, max(coalesce(g.required_from_ms, 0),
				CASE v.state WHEN 'restrict' THEN v.changed_ms ELSE v.time_ms END) + g.fresh_ms + g.grace_ms
			FROM gatekeeper_verdicts v JOIN gatekeeper_scope s ON s.gatekeeper_id = v.gatekeeper_id AND s.device_id = v.device_id
				JOIN gatekeepers g ON g.id = v.gatekeeper_id
			WHERE g.mode = 'required' AND g.paused_ms IS NULL AND g.required_stopped_ms IS NULL
				AND (v.state IN ('ok', 'pending') OR v.result IN ('ended', 'dropped'))
				AND NOT EXISTS (SELECT 1 FROM device_restrictions x WHERE x.gatekeeper_id = g.id AND x.device_id = v.device_id)
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_held x WHERE x.gatekeeper_id = g.id AND x.device_id = v.device_id)`,
		`CREATE VIEW restricted_devices (device_id) AS
			SELECT id FROM devices WHERE consent_restricted_ms IS NOT NULL
			UNION SELECT c.device_id FROM gatekeeper_causes c WHERE c.device_id NOT IN (SELECT device_id FROM device_exempt)`,
		// The triggers of plan 77 §4.2 for the causes (plan 79 §4.12).
		`CREATE TRIGGER identity_device_restrictions_insert AFTER INSERT ON device_restrictions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_device_restrictions_delete AFTER DELETE ON device_restrictions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		`CREATE TRIGGER identity_device_restrictions_update AFTER UPDATE ON device_restrictions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id), (NEW.device_id); END`,
		`CREATE TRIGGER identity_device_exemptions_insert AFTER INSERT ON device_exemptions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_device_exemptions_delete AFTER DELETE ON device_exemptions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		`CREATE TRIGGER identity_device_exemptions_update AFTER UPDATE ON device_exemptions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id), (NEW.device_id); END`,
		`CREATE TRIGGER identity_gatekeeper_verdicts_insert AFTER INSERT ON gatekeeper_verdicts BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_gatekeeper_verdicts_delete AFTER DELETE ON gatekeeper_verdicts BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		// The NOT EXISTS: in an upsert (ON CONFLICT DO UPDATE), SQLite does not use the OR IGNORE of a trigger.
		`CREATE TRIGGER identity_gatekeeper_verdicts_update AFTER UPDATE OF state, result ON gatekeeper_verdicts
			WHEN (OLD.state IS NOT NEW.state OR OLD.result IS NOT NEW.result)
				AND NOT EXISTS (SELECT 1 FROM identity_dirty WHERE subject_id = NEW.device_id)
			BEGIN INSERT INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_gatekeeper_held_insert AFTER INSERT ON gatekeeper_held BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_gatekeeper_held_delete AFTER DELETE ON gatekeeper_held BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		`CREATE TRIGGER identity_gatekeeper_join_grace_insert AFTER INSERT ON gatekeeper_join_grace BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_gatekeeper_join_grace_delete AFTER DELETE ON gatekeeper_join_grace BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		// A change of the scope, the mode, the pause, the stop or the revocation of a gatekeeper: all devices of the
		// network (rare; the old scope is not in the view any more).
		`CREATE TRIGGER identity_gatekeepers_insert AFTER INSERT ON gatekeepers BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE network_id = NEW.network_id; END`,
		`CREATE TRIGGER identity_gatekeepers_update AFTER UPDATE OF scope_kind, scope_id, mode, paused_ms,
				required_stopped_ms, revoked_ms ON gatekeepers
			WHEN OLD.scope_kind IS NOT NEW.scope_kind OR OLD.scope_id IS NOT NEW.scope_id OR OLD.mode IS NOT NEW.mode
				OR OLD.paused_ms IS NOT NEW.paused_ms OR OLD.required_stopped_ms IS NOT NEW.required_stopped_ms
				OR OLD.revoked_ms IS NOT NEW.revoked_ms
			BEGIN INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE network_id = NEW.network_id; END`,
		`CREATE TRIGGER identity_gatekeeper_destinations_insert AFTER INSERT ON gatekeeper_destinations
			WHEN NEW.target_kind = 'device' BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (NEW.target_id); END`,
		`CREATE TRIGGER identity_gatekeeper_destinations_delete AFTER DELETE ON gatekeeper_destinations
			WHEN OLD.target_kind = 'device' BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (OLD.target_id); END`,
		// The roles that take a device out of a scope (and back into it).
		`CREATE TRIGGER identity_route_gateways_insert AFTER INSERT ON route_gateways BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_route_gateways_delete AFTER DELETE ON route_gateways BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		`CREATE TRIGGER identity_route_gateways_update AFTER UPDATE OF device_id ON route_gateways BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id), (NEW.device_id); END`,
		`CREATE TRIGGER identity_exit_nodes_insert AFTER INSERT ON exit_nodes WHEN NEW.device_id IS NOT NULL BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_exit_nodes_delete AFTER DELETE ON exit_nodes WHEN OLD.device_id IS NOT NULL BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		`CREATE TRIGGER identity_wireguard_bridges_insert AFTER INSERT ON wireguard_bridges WHEN NEW.device_id IS NOT NULL
			BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_wireguard_bridges_update AFTER UPDATE OF device_id, deleted_ms ON wireguard_bridges
			WHEN OLD.device_id IS NOT NEW.device_id OR (OLD.deleted_ms IS NULL) IS NOT (NEW.deleted_ms IS NULL) BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT v FROM (SELECT OLD.device_id AS v UNION ALL SELECT NEW.device_id)
				WHERE v IS NOT NULL; END`,
		`CREATE TRIGGER identity_unmanaged_devices_insert AFTER INSERT ON unmanaged_devices BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END`,
		`CREATE TRIGGER identity_unmanaged_devices_delete AFTER DELETE ON unmanaged_devices BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END`,
		// The end of an exemption by the time of the state.
		`CREATE TRIGGER identity_networks_exemptions AFTER UPDATE OF consent_step_ms ON networks
			WHEN OLD.consent_step_ms IS NOT NEW.consent_step_ms BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT e.device_id FROM device_exemptions e JOIN devices d
				ON d.id = e.device_id WHERE d.network_id = NEW.id; END`,
	)},
	// Release 0.60 (plan 79 §4.11, ADR-0105 item 11): the statements of the voters on the signing key of a device in
	// the scope of a gatekeeper (DeviceKeyStatement, purpose "device-key"): the newest of each voter. The device gives
	// them in its proof of the device ID; a verifier needs a majority of the voters.
	{Version: 98, Name: "device key statements", Up: execAll(
		`CREATE TABLE device_key_signatures (
			device_id      TEXT NOT NULL,
			voter_id       TEXT NOT NULL,
			key_epoch      INTEGER NOT NULL CHECK (key_epoch >= 0),
			time_ms        INTEGER NOT NULL,
			valid_until_ms INTEGER NOT NULL,
			signed         BLOB NOT NULL,
			PRIMARY KEY (device_id, voter_id)
		) STRICT`,
	)},
}

// looserCheck replaces the text of a CHECK in the schema of a table with a less strict CHECK (writable_schema).
// The existing rows must satisfy the new CHECK: the old one was stricter. The integrity check follows.
func looserCheck(table, old, new string) func(context.Context, *sql.Tx) error {
	return func(ctx context.Context, tx *sql.Tx) error {
		var version int
		if err := tx.QueryRowContext(ctx, "PRAGMA schema_version").Scan(&version); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "PRAGMA writable_schema = ON"); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE sqlite_schema SET sql = replace(sql, ?, ?)
			WHERE type = 'table' AND name = ? AND instr(sql, ?) > 0`, old, new, table, old)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return fmt.Errorf("table %s: %d schemas with %q (%v)", table, n, old, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA schema_version = %d", version+1)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "PRAGMA writable_schema = OFF"); err != nil {
			return err
		}
		var check string
		if err := tx.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&check); err != nil {
			return err
		}
		if check != "ok" {
			return fmt.Errorf("integrity check after the change of %s: %s", table, check)
		}
		return nil
	}
}
