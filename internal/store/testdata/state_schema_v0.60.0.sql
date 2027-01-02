-- table access_confirmations
CREATE TABLE access_confirmations (
				document_id  TEXT NOT NULL REFERENCES documents (id),
				version      INTEGER NOT NULL,
				user_id      TEXT NOT NULL REFERENCES users (id),
				roles        TEXT NOT NULL,
				confirmed_by TEXT NOT NULL REFERENCES users (id),
				time_ms      INTEGER NOT NULL,
				PRIMARY KEY (document_id, version, user_id)
			) STRICT;

-- table access_requests
CREATE TABLE access_requests (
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
		, enroll_signed BLOB) STRICT;

-- view acting_roles
CREATE VIEW acting_roles AS SELECT r.user_id, r.role FROM user_roles r
				WHERE NOT EXISTS (SELECT 1 FROM role_states s WHERE s.user_id = r.user_id AND s.role = r.role);

-- table audit_chain
CREATE TABLE audit_chain (
			network_id  TEXT PRIMARY KEY REFERENCES networks (id),
			head_seq    INTEGER NOT NULL,
			head_hash   BLOB,
			anchor_seq  INTEGER NOT NULL DEFAULT 0,
			anchor_hash BLOB
		) STRICT;

-- table audit_events
CREATE TABLE audit_events (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			time_ms    INTEGER NOT NULL,
			node_id    TEXT NOT NULL,
			actor      TEXT NOT NULL,
			action     TEXT NOT NULL,
			target     TEXT NOT NULL,
			details    BLOB
		, seq INTEGER, prev_hash BLOB, hash BLOB) STRICT;

-- index audit_events_seq
CREATE UNIQUE INDEX audit_events_seq ON audit_events (network_id, seq) WHERE seq IS NOT NULL;

-- index audit_events_time
CREATE INDEX audit_events_time ON audit_events (network_id, time_ms);

-- table backup_keys
CREATE TABLE backup_keys (
			network_id     TEXT NOT NULL REFERENCES networks (id),
			recipient      TEXT NOT NULL,
			holder_user_id TEXT REFERENCES users (id),
			ciphertext     BLOB,
			code_hash      BLOB,
			challenge_ms   INTEGER NOT NULL DEFAULT 0,
			attested_ms    INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (network_id, recipient)
		) STRICT;

-- table backup_records
CREATE TABLE backup_records (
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
		) STRICT;

-- table backup_targets
CREATE TABLE backup_targets (
			id            TEXT PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			name          TEXT NOT NULL,
			kind          TEXT NOT NULL CHECK (kind IN ('spool', 's3', 'webdav')),
			config        BLOB NOT NULL,
			sealed_secret BLOB,
			state         TEXT NOT NULL CHECK (state IN ('active', 'credentials-missing')),
			set_ms        INTEGER NOT NULL, failed_event_ms INTEGER NOT NULL DEFAULT 0,
			UNIQUE (network_id, name)
		) STRICT;

-- table ca_rotation_signatures
CREATE TABLE ca_rotation_signatures (
			node_id   TEXT NOT NULL REFERENCES ca_rotations (node_id) ON DELETE CASCADE,
			voter_id  TEXT NOT NULL,
			signature BLOB NOT NULL, vote_signature BLOB, -- sign.v1.Signature
			PRIMARY KEY (node_id, voter_id)
		) STRICT;

-- table ca_rotations
CREATE TABLE ca_rotations (
			node_id     TEXT PRIMARY KEY REFERENCES nodes (id),
			network_id  TEXT NOT NULL REFERENCES networks (id),
			next_ca     BLOB NOT NULL,
			manifest    BLOB NOT NULL, -- sign.v1.Signed: the body and the signatures of the proposal
			proposed_ms INTEGER NOT NULL
		) STRICT;

-- table canary_reports
CREATE TABLE canary_reports (
			start_index INTEGER NOT NULL,
			device_id   TEXT NOT NULL,
			ok          INTEGER NOT NULL CHECK (ok IN (0, 1)),
			reason      TEXT NOT NULL,
			PRIMARY KEY (start_index, device_id)
		) STRICT;

-- table change_set_approvals
CREATE TABLE change_set_approvals (
			change_set_id TEXT NOT NULL REFERENCES change_sets (id),
			user_id       TEXT NOT NULL REFERENCES users (id),
			decision      TEXT NOT NULL CHECK (decision IN ('approve', 'reject')),
			signed        BLOB NOT NULL,
			time_ms       INTEGER NOT NULL,
			PRIMARY KEY (change_set_id, user_id)
		) STRICT;

-- table change_sets
CREATE TABLE change_sets (
			id             TEXT PRIMARY KEY,
			network_id     TEXT NOT NULL REFERENCES networks (id),
			base_revision  INTEGER NOT NULL,
			author_user_id TEXT REFERENCES users (id),
			state          TEXT NOT NULL CHECK (state IN ('proposed', 'approved', 'applied', 'rejected', 'expired')),
			effects_hash   BLOB,
			signed         BLOB NOT NULL,
			hash           BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
			created_ms     INTEGER NOT NULL,
			expires_ms     INTEGER NOT NULL
		, document BLOB, proposer_id TEXT) STRICT;

-- index change_sets_state
CREATE INDEX change_sets_state ON change_sets (network_id, state);

-- table command_rejections
CREATE TABLE command_rejections (
			raft_index   INTEGER PRIMARY KEY,
			command_type INTEGER NOT NULL,
			version      INTEGER NOT NULL,
			signer       TEXT NOT NULL,
			reason       TEXT NOT NULL
		) STRICT;

-- table config_documents
CREATE TABLE config_documents (
			network_id    TEXT NOT NULL REFERENCES networks (id),
			type          TEXT NOT NULL,
			revision      INTEGER NOT NULL,
			document_hash BLOB NOT NULL CHECK (length(document_hash) = 32),
			origin        TEXT NOT NULL,
			section       BLOB NOT NULL,
			PRIMARY KEY (network_id, type)
		) STRICT;

-- table consent_records
CREATE TABLE consent_records (
			id          INTEGER PRIMARY KEY,
			document_id TEXT NOT NULL REFERENCES documents (id),
			version     INTEGER NOT NULL,
			user_id     TEXT NOT NULL REFERENCES users (id),
			device_id   TEXT NOT NULL REFERENCES devices (id),
			action      TEXT NOT NULL CHECK (action IN ('accept', 'withdraw')),
			time_ms     INTEGER NOT NULL,
			recorded_ms INTEGER NOT NULL,
			acceptance  BLOB NOT NULL, accepter TEXT NOT NULL DEFAULT 'user', end_ms INTEGER NOT NULL DEFAULT 0, content BLOB,
			FOREIGN KEY (document_id, version) REFERENCES document_versions (document_id, version)
		) STRICT;

-- index consent_records_device
CREATE INDEX consent_records_device ON consent_records (device_id, document_id, time_ms);

-- index consent_records_user
CREATE INDEX consent_records_user ON consent_records (user_id, document_id, time_ms);

-- table credential_key_shares
CREATE TABLE credential_key_shares (
			node_id           TEXT PRIMARY KEY REFERENCES nodes (id),
			credential_pubkey BLOB NOT NULL CHECK (length(credential_pubkey) = 32),
			sealed_key        BLOB NOT NULL,
			shared_by         TEXT NOT NULL REFERENCES nodes (id)
		) STRICT;

-- table credentials
CREATE TABLE credentials (
			id             TEXT PRIMARY KEY,
			user_id        TEXT NOT NULL REFERENCES users (id),
			type           TEXT NOT NULL CHECK (type IN ('password', 'totp', 'webauthn', 'recovery')),
			data           BLOB NOT NULL,
			created_ms     INTEGER NOT NULL,
			last_totp_step INTEGER,
			used_recovery_codes INTEGER NOT NULL CHECK (used_recovery_codes >= 0) -- bit i-1: code i used
		) STRICT;

-- index credentials_user
CREATE INDEX credentials_user ON credentials (user_id);

-- table debug_queries
CREATE TABLE debug_queries (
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
		) STRICT;

-- view device_exempt
CREATE VIEW device_exempt (device_id) AS
			SELECT e.device_id FROM device_exemptions e JOIN devices d ON d.id = e.device_id
				JOIN networks n ON n.id = d.network_id WHERE e.until_ms > n.consent_step_ms;

-- table device_exemptions
CREATE TABLE device_exemptions (
			device_id TEXT PRIMARY KEY,
			until_ms  INTEGER NOT NULL,
			by_user   TEXT NOT NULL,
			reason    TEXT NOT NULL,
			count_30d INTEGER NOT NULL CHECK (count_30d >= 0)
		) STRICT;

-- table device_features
CREATE TABLE device_features (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			feature     TEXT NOT NULL,
			phase       TEXT NOT NULL CHECK (phase IN ('waiting', 'notice', 'enabled')),
			held        INTEGER NOT NULL DEFAULT 0 CHECK (held IN (0, 1)),
			notice_ms   INTEGER NOT NULL DEFAULT 0,
			deadline_ms INTEGER NOT NULL DEFAULT 0,
			enabled_ms  INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (network_id, feature)
		) STRICT, WITHOUT ROWID;

-- table device_grant_versions
CREATE TABLE device_grant_versions (
			device_id   TEXT NOT NULL REFERENCES devices (id),
			document_id TEXT NOT NULL REFERENCES documents (id),
			hash        BLOB NOT NULL CHECK (length(hash) = 32),
			since_ms    INTEGER NOT NULL,
			PRIMARY KEY (device_id, document_id)
		) STRICT;

-- table device_groups
CREATE TABLE device_groups (
			device_id TEXT NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
			group_id  TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
			PRIMARY KEY (device_id, group_id)
		) STRICT;

-- index device_groups_group
CREATE INDEX device_groups_group ON device_groups (group_id);

-- table device_key_signatures
CREATE TABLE device_key_signatures (
			device_id      TEXT NOT NULL,
			voter_id       TEXT NOT NULL,
			key_epoch      INTEGER NOT NULL CHECK (key_epoch >= 0),
			time_ms        INTEGER NOT NULL,
			valid_until_ms INTEGER NOT NULL,
			signed         BLOB NOT NULL,
			PRIMARY KEY (device_id, voter_id)
		) STRICT;

-- table device_postures
CREATE TABLE device_postures (
			device_id       TEXT PRIMARY KEY REFERENCES devices (id),
			network_id      TEXT NOT NULL REFERENCES networks (id),
			node_id         TEXT NOT NULL REFERENCES nodes (id),
			reported_ms     INTEGER NOT NULL,
			custom_settings INTEGER NOT NULL CHECK (custom_settings IN (0, 1)),
			posture         BLOB NOT NULL -- magrathea.api.v1.Posture
		, features TEXT NOT NULL DEFAULT '') STRICT;

-- table device_presence
CREATE TABLE device_presence (
			device_id TEXT NOT NULL REFERENCES devices (id),
			node_id   TEXT NOT NULL REFERENCES nodes (id),
			seen_ms   INTEGER NOT NULL,
			via       TEXT NOT NULL CHECK (via IN ('tunnel', 'api')), report_ms INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (device_id, node_id)
		) STRICT, WITHOUT ROWID;

-- table device_restrictions
CREATE TABLE device_restrictions (
			device_id     TEXT NOT NULL,
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			cause         TEXT NOT NULL CHECK (cause IN ('verdict', 'missing')),
			since_ms      INTEGER NOT NULL,
			end_ms        INTEGER NOT NULL, -- 0: no end
			reason        TEXT NOT NULL,
			text          TEXT NOT NULL,
			PRIMARY KEY (device_id, gatekeeper_id)
		) STRICT;

-- index device_restrictions_gatekeeper
CREATE INDEX device_restrictions_gatekeeper ON device_restrictions (gatekeeper_id);

-- table devices
CREATE TABLE devices (
			id               TEXT PRIMARY KEY,
			network_id       TEXT NOT NULL REFERENCES networks (id),
			name             TEXT NOT NULL,
			owner_user_id    TEXT REFERENCES users (id),
			owner_profile_id TEXT REFERENCES profiles (id),
			state            TEXT NOT NULL
				CHECK (state IN ('pending', 'quarantined', 'active', 'suspended', 'revoked', 'lapsed')),
			nebula_pubkey    BLOB NOT NULL UNIQUE CHECK (length(nebula_pubkey) = 32),
			signing_pubkey   BLOB NOT NULL UNIQUE CHECK (length(signing_pubkey) IN (32, 65)),
			signing_key_id   BLOB NOT NULL UNIQUE CHECK (length(signing_key_id) = 16), -- sign.KeyID: lookup of signed requests
			key_epoch        INTEGER NOT NULL CHECK (key_epoch >= 0),
			host_number      INTEGER NOT NULL CHECK (host_number >= 16),
			ip4              TEXT NOT NULL,
			ip6              TEXT NOT NULL,
			created_ms       INTEGER NOT NULL, suspended_with_owner INTEGER NOT NULL DEFAULT 0 CHECK (suspended_with_owner IN (0, 1)), restricted_until_ms INTEGER, state_since_ms INTEGER NOT NULL DEFAULT 0, debug_until_ms INTEGER NOT NULL DEFAULT 0, debug_scopes TEXT NOT NULL DEFAULT '', debug_mcp INTEGER NOT NULL DEFAULT 0 CHECK (debug_mcp IN (0, 1)), debug_time_ms INTEGER NOT NULL DEFAULT 0, lapsed_with_owner INTEGER NOT NULL DEFAULT 0
			CHECK (lapsed_with_owner IN (0, 1)), oidc_unconfirmed INTEGER NOT NULL DEFAULT 0 CHECK (oidc_unconfirmed IN (0, 1)), idle_ms INTEGER CHECK (idle_ms >= 0), confirm_ms INTEGER CHECK (confirm_ms >= 0), confirmed_ms INTEGER NOT NULL DEFAULT 0 CHECK (confirmed_ms >= 0), consent_restricted_ms INTEGER, debug_admin_user_id TEXT, debug_admin_ms INTEGER NOT NULL DEFAULT 0, debug_ended_ms INTEGER NOT NULL DEFAULT 0, service_reporting_ms INTEGER, confirm_floor_ms INTEGER NOT NULL DEFAULT 0 CHECK (confirm_floor_ms >= 0), login_confirmed_ms INTEGER NOT NULL DEFAULT 0 CHECK (login_confirmed_ms >= 0), access_from_ms INTEGER NOT NULL DEFAULT 0 CHECK (access_from_ms >= 0), identity_epoch INTEGER CHECK (identity_epoch > 0),
			CHECK (owner_user_id IS NOT NULL OR owner_profile_id IS NOT NULL)
		) STRICT;

-- index devices_name
CREATE UNIQUE INDEX devices_name ON devices (network_id, name) WHERE state <> 'revoked';

-- index devices_owner_profile
CREATE INDEX devices_owner_profile ON devices (owner_profile_id) WHERE owner_profile_id IS NOT NULL;

-- index devices_owner_user
CREATE INDEX devices_owner_user ON devices (owner_user_id) WHERE owner_user_id IS NOT NULL;

-- index devices_state
CREATE INDEX devices_state ON devices (network_id, state);

-- table dns_records
CREATE TABLE dns_records (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			type       TEXT NOT NULL CHECK (type IN ('A', 'AAAA', 'CNAME')),
			value      TEXT NOT NULL,
			ttl_s      INTEGER NOT NULL CHECK (ttl_s BETWEEN 1 AND 86400),
			created_ms INTEGER NOT NULL,
			UNIQUE (network_id, name, type, value)
		) STRICT;

-- table document_attachments
CREATE TABLE document_attachments (
			document_id TEXT NOT NULL,
			version     INTEGER NOT NULL,
			position    INTEGER NOT NULL CHECK (position BETWEEN 0 AND 3),
			type        TEXT NOT NULL CHECK (type IN ('ca-certificate')),
			label       TEXT NOT NULL,
			content     BLOB NOT NULL CHECK (length(content) BETWEEN 1 AND 16384),
			PRIMARY KEY (document_id, version, position),
			FOREIGN KEY (document_id, version) REFERENCES document_versions (document_id, version)
		) STRICT, WITHOUT ROWID;

-- table document_versions
CREATE TABLE document_versions (
			document_id  TEXT NOT NULL REFERENCES documents (id),
			version      INTEGER NOT NULL CHECK (version > 0),
			hash         BLOB NOT NULL UNIQUE,
			title        TEXT NOT NULL,
			text         TEXT NOT NULL,
			published_ms INTEGER NOT NULL,
			enforced_ms  INTEGER, limits BLOB, generator INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (document_id, version)
		) STRICT;

-- table documents
CREATE TABLE documents (
			id              TEXT PRIMARY KEY,
			network_id      TEXT NOT NULL REFERENCES networks (id),
			kind            TEXT NOT NULL CHECK (kind IN ('acknowledgement', 'grant', 'attestation')),
			type            TEXT NOT NULL,
			target          TEXT NOT NULL,
			required        INTEGER NOT NULL DEFAULT 0 CHECK (required IN (0, 1)),
			grace_ms        INTEGER NOT NULL CHECK (grace_ms > 0),
			accept_valid_ms INTEGER NOT NULL DEFAULT 0 CHECK (accept_valid_ms >= 0),
			version         INTEGER NOT NULL CHECK (version > 0),
			created_ms      INTEGER NOT NULL,
			retired_ms      INTEGER
		, display_until_ms INTEGER NOT NULL DEFAULT 0 CHECK (display_until_ms >= 0), own_text TEXT, review_period INTEGER NOT NULL DEFAULT 0, required_ms INTEGER NOT NULL DEFAULT 0) STRICT;

-- table edge_attachments
CREATE TABLE edge_attachments (
			public_url TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			relay_url  TEXT NOT NULL,
			spki       BLOB CHECK (spki IS NULL OR length(spki) = 32),
			created_ms INTEGER NOT NULL
		) STRICT, WITHOUT ROWID;

-- table enabled_features
CREATE TABLE enabled_features (
			feature TEXT PRIMARY KEY
		) STRICT, WITHOUT ROWID;

-- table entitlement_signatures
CREATE TABLE entitlement_signatures (
			subject_id     TEXT NOT NULL,
			node_id        TEXT NOT NULL REFERENCES nodes (id),
			time_ms        INTEGER NOT NULL,
			valid_until_ms INTEGER NOT NULL,
			signed         BLOB NOT NULL, -- magrathea.sign.v1.Signed of an Entitlement
			PRIMARY KEY (subject_id, node_id)
		) STRICT;

-- table envelope_seen
CREATE TABLE envelope_seen (
			digest  BLOB PRIMARY KEY CHECK (length(digest) = 32),
			time_ms INTEGER NOT NULL
		) STRICT, WITHOUT ROWID;

-- index envelope_seen_time
CREATE INDEX envelope_seen_time ON envelope_seen (time_ms);

-- table exit_nodes
CREATE TABLE "exit_nodes" (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			device_id  TEXT REFERENCES devices (id),
			created_ms INTEGER NOT NULL,
			node_id    TEXT REFERENCES nodes (id),
			UNIQUE (network_id, name),
			CHECK ((device_id IS NULL) <> (node_id IS NULL))
		) STRICT;

-- index exit_nodes_device
CREATE INDEX exit_nodes_device ON exit_nodes (device_id);

-- index exit_nodes_node
CREATE INDEX exit_nodes_node ON exit_nodes (node_id);

-- table exit_offers
CREATE TABLE exit_offers (
			network_id          TEXT NOT NULL REFERENCES networks (id),
			target_kind         TEXT NOT NULL CHECK (target_kind IN ('profile', 'group')),
			target_id           TEXT NOT NULL,
			mode                TEXT NOT NULL CHECK (mode IN ('off', 'optional', 'default-on', 'required')),
			exit_node_ids       TEXT NOT NULL, -- sorted, one ID on each line; empty: none
			kill_switch         TEXT NOT NULL CHECK (kill_switch IN ('default', 'on', 'off')),
			block_local_network INTEGER NOT NULL CHECK (block_local_network IN (0, 1)), priority INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (network_id, target_kind, target_id)
		) STRICT;

-- table fsm_state
CREATE TABLE fsm_state (
			id            INTEGER PRIMARY KEY CHECK (id = 1),
			applied_index INTEGER NOT NULL,
			applied_term  INTEGER NOT NULL
		) STRICT;

-- view gatekeeper_causes
CREATE VIEW gatekeeper_causes (gatekeeper_id, device_id, computed) AS
			SELECT r.gatekeeper_id, r.device_id, 0 FROM device_restrictions r JOIN gatekeeper_scope s
				ON s.gatekeeper_id = r.gatekeeper_id AND s.device_id = r.device_id
			UNION ALL SELECT s.gatekeeper_id, s.device_id, 1 FROM gatekeeper_scope s JOIN gatekeepers g ON g.id = s.gatekeeper_id
				WHERE g.mode = 'required' AND g.paused_ms IS NULL AND g.required_stopped_ms IS NULL
				AND NOT EXISTS (SELECT 1 FROM device_restrictions r WHERE r.gatekeeper_id = g.id AND r.device_id = s.device_id)
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_verdicts v WHERE v.gatekeeper_id = g.id AND v.device_id = s.device_id
					AND (v.state <> 'restrict' OR v.result IN ('last-owner', 'ended', 'dropped')
						OR EXISTS (SELECT 1 FROM gatekeeper_held h WHERE h.gatekeeper_id = g.id AND h.device_id = s.device_id)))
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_join_grace j WHERE j.gatekeeper_id = g.id AND j.device_id = s.device_id);

-- view gatekeeper_deadlines
CREATE VIEW gatekeeper_deadlines (gatekeeper_id, device_id, deadline_ms) AS
			SELECT g.id, v.device_id, max(coalesce(g.required_from_ms, 0),
				CASE v.state WHEN 'restrict' THEN v.changed_ms ELSE v.time_ms END) + g.fresh_ms + g.grace_ms
			FROM gatekeeper_verdicts v JOIN gatekeeper_scope s ON s.gatekeeper_id = v.gatekeeper_id AND s.device_id = v.device_id
				JOIN gatekeepers g ON g.id = v.gatekeeper_id
			WHERE g.mode = 'required' AND g.paused_ms IS NULL AND g.required_stopped_ms IS NULL
				AND (v.state IN ('ok', 'pending') OR v.result IN ('ended', 'dropped'))
				AND NOT EXISTS (SELECT 1 FROM device_restrictions x WHERE x.gatekeeper_id = g.id AND x.device_id = v.device_id)
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_held x WHERE x.gatekeeper_id = g.id AND x.device_id = v.device_id);

-- table gatekeeper_destinations
CREATE TABLE gatekeeper_destinations (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			target_kind   TEXT NOT NULL CHECK (target_kind IN ('device', 'k8s-service')),
			target_id     TEXT NOT NULL,
			proto         TEXT NOT NULL CHECK (proto IN ('tcp', 'udp')),
			ports         TEXT NOT NULL, -- sorted, separated by commas
			PRIMARY KEY (gatekeeper_id, target_id, proto)
		) STRICT;

-- table gatekeeper_held
CREATE TABLE gatekeeper_held (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			device_id     TEXT NOT NULL,
			held_ms       INTEGER NOT NULL,
			reason        TEXT NOT NULL,
			text          TEXT NOT NULL,
			end_ms        INTEGER NOT NULL,
			PRIMARY KEY (gatekeeper_id, device_id)
		) STRICT;

-- table gatekeeper_join_grace
CREATE TABLE gatekeeper_join_grace (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			device_id     TEXT NOT NULL,
			until_ms      INTEGER NOT NULL,
			PRIMARY KEY (gatekeeper_id, device_id)
		) STRICT;

-- view gatekeeper_members
CREATE VIEW gatekeeper_members (gatekeeper_id, device_id) AS
			SELECT g.id, d.id FROM gatekeepers g JOIN devices d ON d.network_id = g.network_id AND d.owner_profile_id = g.scope_id
				WHERE g.revoked_ms IS NULL AND g.scope_kind = 'profile'
			UNION SELECT g.id, dg.device_id FROM gatekeepers g JOIN groups gr ON gr.id = g.scope_id AND gr.deleted_ms IS NULL
				JOIN device_groups dg ON dg.group_id = g.scope_id WHERE g.revoked_ms IS NULL AND g.scope_kind = 'group'
			UNION SELECT g.id, d.id FROM gatekeepers g JOIN groups gr ON gr.id = g.scope_id AND gr.deleted_ms IS NULL
				JOIN user_groups ug ON ug.group_id = g.scope_id JOIN devices d ON d.owner_user_id = ug.user_id
				WHERE g.revoked_ms IS NULL AND g.scope_kind = 'group'
			UNION SELECT g.id, d.id FROM gatekeepers g JOIN groups gr ON gr.id = g.scope_id AND gr.deleted_ms IS NULL
				JOIN profile_groups pg ON pg.group_id = g.scope_id JOIN devices d ON d.owner_profile_id = pg.profile_id
				WHERE g.revoked_ms IS NULL AND g.scope_kind = 'group';

-- table gatekeeper_restricts
CREATE TABLE gatekeeper_restricts (
			gatekeeper_id TEXT NOT NULL REFERENCES gatekeepers (id),
			device_id     TEXT NOT NULL,
			at_ms         INTEGER NOT NULL
		) STRICT;

-- index gatekeeper_restricts_time
CREATE INDEX gatekeeper_restricts_time ON gatekeeper_restricts (gatekeeper_id, at_ms);

-- view gatekeeper_scope
CREATE VIEW gatekeeper_scope (gatekeeper_id, device_id) AS
			SELECT m.gatekeeper_id, m.device_id FROM gatekeeper_members m
			WHERE NOT EXISTS (SELECT 1 FROM k8s_proxies x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM workload_instances x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM unmanaged_devices x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM route_gateways x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM exit_nodes x WHERE x.device_id = m.device_id)
				AND NOT EXISTS (SELECT 1 FROM wireguard_bridges x WHERE x.device_id = m.device_id AND x.deleted_ms IS NULL)
				AND NOT EXISTS (SELECT 1 FROM gatekeeper_destinations x JOIN gatekeepers xg ON xg.id = x.gatekeeper_id
					AND xg.revoked_ms IS NULL WHERE x.target_kind = 'device' AND x.target_id = m.device_id);

-- table gatekeeper_verdicts
CREATE TABLE gatekeeper_verdicts (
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
		) STRICT;

-- index gatekeeper_verdicts_device
CREATE INDEX gatekeeper_verdicts_device ON gatekeeper_verdicts (device_id);

-- table gatekeepers
CREATE TABLE gatekeepers (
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
		) STRICT;

-- table groups
CREATE TABLE groups (
			id          TEXT PRIMARY KEY,
			network_id  TEXT NOT NULL REFERENCES networks (id),
			name        TEXT NOT NULL,
			description TEXT NOT NULL,
			created_ms  INTEGER NOT NULL,
			deleted_ms  INTEGER
		, idp_id TEXT REFERENCES idps (id), idp_value TEXT, idp_approve INTEGER NOT NULL DEFAULT 0 CHECK (idp_approve IN (0, 1)), idle_ms INTEGER CHECK (idle_ms >= 0), confirm_ms INTEGER CHECK (confirm_ms >= 0)) STRICT;

-- index groups_idp_value
CREATE UNIQUE INDEX groups_idp_value ON groups (idp_id, idp_value) WHERE idp_id IS NOT NULL AND deleted_ms IS NULL;

-- index groups_name
CREATE UNIQUE INDEX groups_name ON groups (network_id, name) WHERE deleted_ms IS NULL;

-- table host_paths
CREATE TABLE host_paths (
			from_id  TEXT NOT NULL,
			to_id    TEXT NOT NULL,
			source   TEXT NOT NULL CHECK (source IN ('node', 'device')),
			seen_ms  INTEGER NOT NULL,
			kind     TEXT NOT NULL CHECK (kind IN ('direct', 'relay')),
			relay_id TEXT NOT NULL DEFAULT '',
			reporter TEXT NOT NULL, same_lan INTEGER NOT NULL DEFAULT 0 CHECK (same_lan IN (0, 1)),
			PRIMARY KEY (from_id, to_id, source, seen_ms)
		) STRICT, WITHOUT ROWID;

-- index host_paths_seen
CREATE INDEX host_paths_seen ON host_paths (seen_ms);

-- table identity_bounds
CREATE TABLE identity_bounds (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			kind        TEXT NOT NULL CHECK (kind IN ('device', 'unmanaged')),
			bound_ms    INTEGER NOT NULL CHECK (bound_ms >= 0),
			lost_end_ms INTEGER NOT NULL,
			PRIMARY KEY (network_id, kind)
		) STRICT;

-- trigger identity_device_exemptions_delete
CREATE TRIGGER identity_device_exemptions_delete AFTER DELETE ON device_exemptions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_device_exemptions_insert
CREATE TRIGGER identity_device_exemptions_insert AFTER INSERT ON device_exemptions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_device_exemptions_update
CREATE TRIGGER identity_device_exemptions_update AFTER UPDATE ON device_exemptions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id), (NEW.device_id); END;

-- trigger identity_device_groups_delete
CREATE TRIGGER identity_device_groups_delete AFTER DELETE ON device_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_device_groups_insert
CREATE TRIGGER identity_device_groups_insert AFTER INSERT ON device_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_device_groups_update
CREATE TRIGGER identity_device_groups_update AFTER UPDATE ON device_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id), (NEW.device_id); END;

-- trigger identity_device_restrictions_delete
CREATE TRIGGER identity_device_restrictions_delete AFTER DELETE ON device_restrictions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_device_restrictions_insert
CREATE TRIGGER identity_device_restrictions_insert AFTER INSERT ON device_restrictions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_device_restrictions_update
CREATE TRIGGER identity_device_restrictions_update AFTER UPDATE ON device_restrictions BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id), (NEW.device_id); END;

-- trigger identity_devices_delete
CREATE TRIGGER identity_devices_delete AFTER DELETE ON devices BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.id); END;

-- trigger identity_devices_epoch
CREATE TRIGGER identity_devices_epoch AFTER UPDATE OF identity_epoch ON devices
			WHEN OLD.identity_epoch IS NOT NEW.identity_epoch BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END;

-- trigger identity_devices_insert
CREATE TRIGGER identity_devices_insert AFTER INSERT ON devices BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END;

-- trigger identity_devices_update
CREATE TRIGGER identity_devices_update AFTER UPDATE OF state, name, ip4, ip6, owner_user_id, owner_profile_id,
				nebula_pubkey, restricted_until_ms, consent_restricted_ms ON devices
			WHEN OLD.state IS NOT NEW.state OR OLD.name IS NOT NEW.name OR OLD.ip4 IS NOT NEW.ip4 OR OLD.ip6 IS NOT NEW.ip6
				OR OLD.owner_user_id IS NOT NEW.owner_user_id OR OLD.owner_profile_id IS NOT NEW.owner_profile_id
				OR OLD.nebula_pubkey IS NOT NEW.nebula_pubkey
				OR (OLD.restricted_until_ms IS NULL) IS NOT (NEW.restricted_until_ms IS NULL)
				OR (OLD.consent_restricted_ms IS NULL) IS NOT (NEW.consent_restricted_ms IS NULL)
			BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END;

-- table identity_dirty
CREATE TABLE identity_dirty (subject_id TEXT PRIMARY KEY) STRICT;

-- table identity_epochs
CREATE TABLE identity_epochs (
			network_id TEXT NOT NULL REFERENCES networks (id),
			epoch      INTEGER NOT NULL CHECK (epoch > 0),
			group_name TEXT NOT NULL,
			started_ms INTEGER NOT NULL,
			end_ms     INTEGER NOT NULL,
			PRIMARY KEY (network_id, epoch)
		) STRICT;

-- index identity_epochs_group
CREATE INDEX identity_epochs_group ON identity_epochs (network_id, group_name, started_ms);

-- trigger identity_exit_nodes_delete
CREATE TRIGGER identity_exit_nodes_delete AFTER DELETE ON exit_nodes WHEN OLD.device_id IS NOT NULL BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_exit_nodes_insert
CREATE TRIGGER identity_exit_nodes_insert AFTER INSERT ON exit_nodes WHEN NEW.device_id IS NOT NULL BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_gatekeeper_destinations_delete
CREATE TRIGGER identity_gatekeeper_destinations_delete AFTER DELETE ON gatekeeper_destinations
			WHEN OLD.target_kind = 'device' BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (OLD.target_id); END;

-- trigger identity_gatekeeper_destinations_insert
CREATE TRIGGER identity_gatekeeper_destinations_insert AFTER INSERT ON gatekeeper_destinations
			WHEN NEW.target_kind = 'device' BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (NEW.target_id); END;

-- trigger identity_gatekeeper_held_delete
CREATE TRIGGER identity_gatekeeper_held_delete AFTER DELETE ON gatekeeper_held BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_gatekeeper_held_insert
CREATE TRIGGER identity_gatekeeper_held_insert AFTER INSERT ON gatekeeper_held BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_gatekeeper_join_grace_delete
CREATE TRIGGER identity_gatekeeper_join_grace_delete AFTER DELETE ON gatekeeper_join_grace BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_gatekeeper_join_grace_insert
CREATE TRIGGER identity_gatekeeper_join_grace_insert AFTER INSERT ON gatekeeper_join_grace BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_gatekeeper_verdicts_delete
CREATE TRIGGER identity_gatekeeper_verdicts_delete AFTER DELETE ON gatekeeper_verdicts BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_gatekeeper_verdicts_insert
CREATE TRIGGER identity_gatekeeper_verdicts_insert AFTER INSERT ON gatekeeper_verdicts BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_gatekeeper_verdicts_update
CREATE TRIGGER identity_gatekeeper_verdicts_update AFTER UPDATE OF state, result ON gatekeeper_verdicts
			WHEN (OLD.state IS NOT NEW.state OR OLD.result IS NOT NEW.result)
				AND NOT EXISTS (SELECT 1 FROM identity_dirty WHERE subject_id = NEW.device_id)
			BEGIN INSERT INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_gatekeepers_insert
CREATE TRIGGER identity_gatekeepers_insert AFTER INSERT ON gatekeepers BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE network_id = NEW.network_id; END;

-- trigger identity_gatekeepers_update
CREATE TRIGGER identity_gatekeepers_update AFTER UPDATE OF scope_kind, scope_id, mode, paused_ms,
				required_stopped_ms, revoked_ms ON gatekeepers
			WHEN OLD.scope_kind IS NOT NEW.scope_kind OR OLD.scope_id IS NOT NEW.scope_id OR OLD.mode IS NOT NEW.mode
				OR OLD.paused_ms IS NOT NEW.paused_ms OR OLD.required_stopped_ms IS NOT NEW.required_stopped_ms
				OR OLD.revoked_ms IS NOT NEW.revoked_ms
			BEGIN INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE network_id = NEW.network_id; END;

-- trigger identity_groups_update
CREATE TRIGGER identity_groups_update AFTER UPDATE OF name, deleted_ms ON groups
			WHEN OLD.name IS NOT NEW.name OR (OLD.deleted_ms IS NULL) IS NOT (NEW.deleted_ms IS NULL) BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT device_id FROM device_groups WHERE group_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT d.id FROM user_groups ug JOIN devices d ON d.owner_user_id = ug.user_id
				WHERE ug.group_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT d.id FROM profile_groups pg
				JOIN devices d ON d.owner_profile_id = pg.profile_id WHERE pg.group_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT t.id FROM profile_groups pg JOIN tokens t ON t.profile_id = pg.profile_id
				WHERE pg.group_id = NEW.id; END;

-- trigger identity_ip_leases_delete
CREATE TRIGGER identity_ip_leases_delete AFTER DELETE ON ip_leases BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || OLD.node_id); END;

-- trigger identity_ip_leases_insert
CREATE TRIGGER identity_ip_leases_insert AFTER INSERT ON ip_leases BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || NEW.node_id); END;

-- trigger identity_ip_leases_update
CREATE TRIGGER identity_ip_leases_update AFTER UPDATE OF node_id, host_number, network_id ON ip_leases BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || OLD.node_id), ('lease:' || NEW.node_id); END;

-- trigger identity_k8s_proxies_delete
CREATE TRIGGER identity_k8s_proxies_delete AFTER DELETE ON k8s_proxies WHEN OLD.device_id IS NOT NULL BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_k8s_proxies_insert
CREATE TRIGGER identity_k8s_proxies_insert AFTER INSERT ON k8s_proxies WHEN NEW.device_id IS NOT NULL BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_k8s_proxies_update
CREATE TRIGGER identity_k8s_proxies_update AFTER UPDATE OF device_id ON k8s_proxies
			WHEN OLD.device_id IS NOT NEW.device_id BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT v FROM (SELECT OLD.device_id AS v UNION ALL SELECT NEW.device_id)
				WHERE v IS NOT NULL; END;

-- trigger identity_networks_bounds
CREATE TRIGGER identity_networks_bounds AFTER UPDATE OF max_replica_staleness_ms, unmanaged_max_lifetime_ms ON networks
			WHEN OLD.max_replica_staleness_ms IS NOT NEW.max_replica_staleness_ms
				OR OLD.unmanaged_max_lifetime_ms IS NOT NEW.unmanaged_max_lifetime_ms BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('net:' || NEW.id); END;

-- trigger identity_networks_exemptions
CREATE TRIGGER identity_networks_exemptions AFTER UPDATE OF consent_step_ms ON networks
			WHEN OLD.consent_step_ms IS NOT NEW.consent_step_ms BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT e.device_id FROM device_exemptions e JOIN devices d
				ON d.id = e.device_id WHERE d.network_id = NEW.id; END;

-- trigger identity_networks_update
CREATE TRIGGER identity_networks_update AFTER UPDATE OF cidr4, cidr6, dns_zone ON networks
			WHEN OLD.cidr4 IS NOT NEW.cidr4 OR OLD.cidr6 IS NOT NEW.cidr6 OR OLD.dns_zone IS NOT NEW.dns_zone BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE network_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens WHERE network_id = NEW.id;
			INSERT OR IGNORE INTO identity_dirty SELECT 'lease:' || id FROM nodes WHERE network_id = NEW.id; END;

-- trigger identity_nodes_delete
CREATE TRIGGER identity_nodes_delete AFTER DELETE ON nodes BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || OLD.id); END;

-- trigger identity_nodes_update
CREATE TRIGGER identity_nodes_update AFTER UPDATE OF state ON nodes WHEN OLD.state IS NOT NEW.state BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('lease:' || NEW.id); END;

-- trigger identity_profile_groups_delete
CREATE TRIGGER identity_profile_groups_delete AFTER DELETE ON profile_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_profile_id = OLD.profile_id;
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens WHERE profile_id = OLD.profile_id; END;

-- trigger identity_profile_groups_insert
CREATE TRIGGER identity_profile_groups_insert AFTER INSERT ON profile_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_profile_id = NEW.profile_id;
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens WHERE profile_id = NEW.profile_id; END;

-- trigger identity_profile_groups_update
CREATE TRIGGER identity_profile_groups_update AFTER UPDATE ON profile_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_profile_id IN (OLD.profile_id, NEW.profile_id);
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM tokens WHERE profile_id IN (OLD.profile_id, NEW.profile_id); END;

-- trigger identity_profiles_delete
CREATE TRIGGER identity_profiles_delete AFTER DELETE ON profiles BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('net:' || OLD.network_id); END;

-- trigger identity_profiles_insert
CREATE TRIGGER identity_profiles_insert AFTER INSERT ON profiles BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('net:' || NEW.network_id); END;

-- trigger identity_profiles_update
CREATE TRIGGER identity_profiles_update AFTER UPDATE OF outage_budget_ms ON profiles
			WHEN OLD.outage_budget_ms IS NOT NEW.outage_budget_ms BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES ('net:' || NEW.network_id); END;

-- table identity_reductions
CREATE TABLE identity_reductions (
			subject_id TEXT NOT NULL,
			group_name TEXT NOT NULL, -- empty: the whole subject; host:<n>: a host number that left a lease
			since_ms   INTEGER NOT NULL,
			end_ms     INTEGER NOT NULL,
			PRIMARY KEY (subject_id, group_name)
		) STRICT;

-- index identity_reductions_end
CREATE INDEX identity_reductions_end ON identity_reductions (end_ms);

-- trigger identity_route_gateways_delete
CREATE TRIGGER identity_route_gateways_delete AFTER DELETE ON route_gateways BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_route_gateways_insert
CREATE TRIGGER identity_route_gateways_insert AFTER INSERT ON route_gateways BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_route_gateways_update
CREATE TRIGGER identity_route_gateways_update AFTER UPDATE OF device_id ON route_gateways BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id), (NEW.device_id); END;

-- table identity_shadow
CREATE TABLE identity_shadow (
			subject_id  TEXT PRIMARY KEY,
			fields      BLOB NOT NULL, -- magrathea.raft.v1.IdentityFields, deterministic
			lifetime_ms INTEGER NOT NULL CHECK (lifetime_ms >= 0)
		) STRICT;

-- trigger identity_tokens_delete
CREATE TRIGGER identity_tokens_delete AFTER DELETE ON tokens BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.id); END;

-- trigger identity_tokens_insert
CREATE TRIGGER identity_tokens_insert AFTER INSERT ON tokens BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END;

-- trigger identity_tokens_update
CREATE TRIGGER identity_tokens_update AFTER UPDATE OF kind, approval_mode, profile_id, revoked_ms, host_number,
				proof_pubkey ON tokens
			WHEN OLD.kind IS NOT NEW.kind OR OLD.approval_mode IS NOT NEW.approval_mode OR OLD.profile_id IS NOT NEW.profile_id
				OR OLD.revoked_ms IS NOT NEW.revoked_ms OR OLD.host_number IS NOT NEW.host_number
				OR OLD.proof_pubkey IS NOT NEW.proof_pubkey
			BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (NEW.id); END;

-- trigger identity_unmanaged_devices_delete
CREATE TRIGGER identity_unmanaged_devices_delete AFTER DELETE ON unmanaged_devices BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_unmanaged_devices_insert
CREATE TRIGGER identity_unmanaged_devices_insert AFTER INSERT ON unmanaged_devices BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_user_groups_delete
CREATE TRIGGER identity_user_groups_delete AFTER DELETE ON user_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_user_id = OLD.user_id; END;

-- trigger identity_user_groups_insert
CREATE TRIGGER identity_user_groups_insert AFTER INSERT ON user_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_user_id = NEW.user_id; END;

-- trigger identity_user_groups_update
CREATE TRIGGER identity_user_groups_update AFTER UPDATE ON user_groups BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_user_id IN (OLD.user_id, NEW.user_id); END;

-- trigger identity_users_login
CREATE TRIGGER identity_users_login AFTER UPDATE OF login ON users WHEN OLD.login IS NOT NEW.login BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT id FROM devices WHERE owner_user_id = NEW.id; END;

-- trigger identity_wireguard_bridges_insert
CREATE TRIGGER identity_wireguard_bridges_insert AFTER INSERT ON wireguard_bridges WHEN NEW.device_id IS NOT NULL
			BEGIN INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- trigger identity_wireguard_bridges_update
CREATE TRIGGER identity_wireguard_bridges_update AFTER UPDATE OF device_id, deleted_ms ON wireguard_bridges
			WHEN OLD.device_id IS NOT NEW.device_id OR (OLD.deleted_ms IS NULL) IS NOT (NEW.deleted_ms IS NULL) BEGIN
			INSERT OR IGNORE INTO identity_dirty SELECT v FROM (SELECT OLD.device_id AS v UNION ALL SELECT NEW.device_id)
				WHERE v IS NOT NULL; END;

-- trigger identity_workload_instances_delete
CREATE TRIGGER identity_workload_instances_delete AFTER DELETE ON workload_instances BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (OLD.device_id); END;

-- trigger identity_workload_instances_insert
CREATE TRIGGER identity_workload_instances_insert AFTER INSERT ON workload_instances BEGIN
			INSERT OR IGNORE INTO identity_dirty VALUES (NEW.device_id); END;

-- table idp_clients
CREATE TABLE idp_clients (
			idp_id    TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			kind      TEXT NOT NULL CHECK (kind IN ('browser', 'device', 'web')),
			client_id TEXT NOT NULL,
			auth      TEXT NOT NULL CHECK (auth IN ('none', 'secret')),
			secret    BLOB,
			PRIMARY KEY (idp_id, kind)
		) STRICT, WITHOUT ROWID;

-- table idp_proofs
CREATE TABLE idp_proofs (
			user_id        TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
			idp_id         TEXT NOT NULL REFERENCES idps (id),
			client_kind    TEXT NOT NULL,
			refresh_token  BLOB,
			account_at_ms  INTEGER NOT NULL,
			seen_at_ms     INTEGER NOT NULL,
			auth_at_ms     INTEGER NOT NULL,
			lapse_reason   TEXT CHECK (lapse_reason IN ('refused', 'logout', 'max-age', 'rules', 'scim', 'restore', 'unreachable')),
			lapse_ms       INTEGER
		, subject TEXT, auth_time_ms INTEGER CHECK (auth_time_ms >= 0)) STRICT, WITHOUT ROWID;

-- index idp_proofs_subject
CREATE INDEX idp_proofs_subject ON idp_proofs (idp_id, subject) WHERE subject IS NOT NULL;

-- table idps
CREATE TABLE idps (
			id            TEXT PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			name          TEXT NOT NULL,
			issuer        TEXT NOT NULL,
			key_claim     TEXT NOT NULL,
			login_claim   TEXT NOT NULL,
			coupling      TEXT NOT NULL CHECK (coupling IN ('account', 'session', 'login-only')),
			insecure_http INTEGER NOT NULL CHECK (insecure_http IN (0, 1)),
			created_ms    INTEGER NOT NULL, refresh_interval_ms INTEGER NOT NULL DEFAULT 3600000, browser_max_age_ms INTEGER NOT NULL DEFAULT 2592000000, auth_max_age_ms INTEGER NOT NULL DEFAULT 0, unreachable_grace_ms INTEGER NOT NULL DEFAULT 86400000, unreachable_resume TEXT NOT NULL DEFAULT 'auto' CHECK (unreachable_resume IN ('auto', 'login')), mass_refusal_percent INTEGER NOT NULL DEFAULT 20, mass_refusal_min INTEGER NOT NULL DEFAULT 5, logout_effect TEXT NOT NULL DEFAULT 'sessions' CHECK (logout_effect IN ('sessions', 'devices')), max_idp_groups INTEGER NOT NULL DEFAULT 16, scim_mass_percent INTEGER NOT NULL DEFAULT 10, scim_mass_min INTEGER NOT NULL DEFAULT 20, scim_mass_window_ms INTEGER NOT NULL DEFAULT 3600000,
			UNIQUE (network_id, name),
			UNIQUE (network_id, issuer)
		) STRICT;

-- table ip_allocations
CREATE TABLE ip_allocations (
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
		) STRICT;

-- index ip_allocations_device
CREATE UNIQUE INDEX ip_allocations_device ON ip_allocations (device_id) WHERE device_id IS NOT NULL;

-- table ip_leases
CREATE TABLE ip_leases (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			host_number INTEGER NOT NULL CHECK (host_number >= 16),
			node_id     TEXT NOT NULL REFERENCES nodes (id),
			PRIMARY KEY (network_id, host_number)
		) STRICT;

-- index ip_leases_node
CREATE INDEX ip_leases_node ON ip_leases (node_id);

-- table issue_anomalies
CREATE TABLE issue_anomalies (
			fingerprint    BLOB PRIMARY KEY,
			network_id     TEXT NOT NULL REFERENCES networks (id),
			source         TEXT NOT NULL CHECK (source IN ('content', 'observed')),
			node_id        TEXT NOT NULL REFERENCES nodes (id), -- content: the issuer; observed: the reporter
			device_id      TEXT,
			reason         TEXT NOT NULL,
			detected_index INTEGER NOT NULL,
			resolved_index INTEGER
		) STRICT;

-- table issue_log_ahead
CREATE TABLE issue_log_ahead (
			node_id TEXT NOT NULL REFERENCES nodes (id),
			seq     INTEGER NOT NULL,
			time_ms INTEGER NOT NULL,
			PRIMARY KEY (node_id, seq)
		) STRICT, WITHOUT ROWID;

-- table issue_log_gaps
CREATE TABLE issue_log_gaps (
			node_id  TEXT NOT NULL REFERENCES nodes (id),
			from_seq INTEGER NOT NULL,
			to_seq   INTEGER NOT NULL,
			missing  INTEGER NOT NULL,
			anomaly  BLOB NOT NULL, -- the key of the entry in issue_anomalies
			PRIMARY KEY (node_id, from_seq)
		) STRICT, WITHOUT ROWID;

-- table issue_log_nodes
CREATE TABLE issue_log_nodes (
			node_id      TEXT PRIMARY KEY REFERENCES nodes (id),
			next_seq     INTEGER NOT NULL,
			last_time_ms INTEGER NOT NULL,
			api_pubkey   BLOB NOT NULL CHECK (length(api_pubkey) = 32)
		) STRICT;

-- table issued_cert_groups
CREATE TABLE issued_cert_groups (
			fingerprint BLOB NOT NULL REFERENCES issued_certs (fingerprint) ON DELETE CASCADE,
			group_name  TEXT NOT NULL,
			PRIMARY KEY (fingerprint, group_name)
		) STRICT;

-- table issued_certs
CREATE TABLE issued_certs (
			fingerprint   BLOB PRIMARY KEY,
			network_id    TEXT NOT NULL REFERENCES networks (id),
			device_id     TEXT REFERENCES devices (id),
			node_id       TEXT NOT NULL REFERENCES nodes (id),
			kind          TEXT NOT NULL CHECK (kind IN ('bootstrap', 'operational')),
			not_before_ms INTEGER NOT NULL,
			not_after_ms  INTEGER NOT NULL CHECK (not_after_ms > not_before_ms),
			key_epoch     INTEGER NOT NULL CHECK (key_epoch >= 0) -- key epoch of the device; older epochs are blocked
		, subject_id TEXT) STRICT;

-- index issued_certs_device
CREATE INDEX issued_certs_device ON issued_certs (device_id) WHERE device_id IS NOT NULL;

-- index issued_certs_expiry
CREATE INDEX issued_certs_expiry ON issued_certs (network_id, not_after_ms);

-- table k8s_clusters
CREATE TABLE k8s_clusters (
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
			last_request_ms INTEGER NOT NULL DEFAULT 0, gateway_api TEXT NOT NULL DEFAULT 'off' CHECK (gateway_api IN ('off', 'on')), max_names INTEGER NOT NULL DEFAULT 500 CHECK (max_names BETWEEN 1 AND 10000), free_labels TEXT NOT NULL DEFAULT '',
			UNIQUE (network_id, name)
		) STRICT;

-- table k8s_name_approvals
CREATE TABLE k8s_name_approvals (
				cluster_id       TEXT NOT NULL REFERENCES k8s_clusters (id) ON DELETE CASCADE,
				name             TEXT NOT NULL,
				source_namespace TEXT NOT NULL,
				approved_ms      INTEGER NOT NULL,
				PRIMARY KEY (cluster_id, name, source_namespace)
			) STRICT, WITHOUT ROWID;

-- table k8s_name_results
CREATE TABLE k8s_name_results (
				publication_id   TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
				name             TEXT NOT NULL,
				source_kind      TEXT NOT NULL CHECK (source_kind IN ('service', 'route')),
				source_namespace TEXT NOT NULL,
				source_object    TEXT NOT NULL,
				result           TEXT NOT NULL CHECK (result IN ('applied', 'waiting', 'refused')),
				reason           TEXT NOT NULL,
				PRIMARY KEY (publication_id, name)
			) STRICT, WITHOUT ROWID;

-- table k8s_names
CREATE TABLE k8s_names (
			network_id     TEXT NOT NULL REFERENCES networks (id),
			name           TEXT NOT NULL,
			publication_id TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
			kind           TEXT NOT NULL CHECK (kind IN ('template', 'short', 'zone', 'extra')),
			approved       INTEGER NOT NULL CHECK (approved IN (0, 1)), source_kind TEXT NOT NULL DEFAULT '', source_namespace TEXT NOT NULL DEFAULT '', source_object TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (network_id, name)
		) STRICT, WITHOUT ROWID;

-- index k8s_names_publication
CREATE INDEX k8s_names_publication ON k8s_names (publication_id);

-- table k8s_namespace_groups
CREATE TABLE k8s_namespace_groups (
			cluster_id TEXT NOT NULL,
			namespace  TEXT NOT NULL,
			group_id   TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (cluster_id, namespace, group_id),
			FOREIGN KEY (cluster_id, namespace) REFERENCES k8s_namespaces (cluster_id, namespace) ON DELETE CASCADE
		) STRICT, WITHOUT ROWID;

-- index k8s_namespace_groups_group
CREATE INDEX k8s_namespace_groups_group ON k8s_namespace_groups (group_id);

-- table k8s_namespaces
CREATE TABLE k8s_namespaces (
			cluster_id  TEXT NOT NULL REFERENCES k8s_clusters (id) ON DELETE CASCADE,
			namespace   TEXT NOT NULL,
			short_names TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'services'
				CHECK (kind IN ('services', 'routes', 'controller')), zone_names TEXT NOT NULL DEFAULT '', wildcards TEXT NOT NULL DEFAULT '', identity TEXT NOT NULL DEFAULT '', identity_strict TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (cluster_id, namespace)
		) STRICT, WITHOUT ROWID;

-- table k8s_pending
CREATE TABLE k8s_pending (
			cluster_id TEXT NOT NULL REFERENCES k8s_clusters (id) ON DELETE CASCADE,
			namespace  TEXT NOT NULL,
			service    TEXT NOT NULL,
			request    BLOB NOT NULL,
			reason     TEXT NOT NULL CHECK (reason IN ('Pending', 'NamePending')),
			created_ms INTEGER NOT NULL,
			PRIMARY KEY (cluster_id, namespace, service)
		) STRICT, WITHOUT ROWID;

-- table k8s_pending_names
CREATE TABLE k8s_pending_names (
				publication_id   TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
				source_namespace TEXT NOT NULL,
				request          BLOB NOT NULL,
				created_ms       INTEGER NOT NULL,
				PRIMARY KEY (publication_id, source_namespace)
			) STRICT, WITHOUT ROWID;

-- table k8s_proxies
CREATE TABLE k8s_proxies (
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
			enrolled_ms    INTEGER NOT NULL DEFAULT 0, token_iat_ms INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (publication_id, replica),
			UNIQUE (network_id, name),
			UNIQUE (network_id, host_number)
		) STRICT;

-- table k8s_publication_groups
CREATE TABLE k8s_publication_groups (
			publication_id TEXT NOT NULL REFERENCES k8s_publications (id) ON DELETE CASCADE,
			group_id       TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (publication_id, group_id)
		) STRICT, WITHOUT ROWID;

-- index k8s_publication_groups_group
CREATE INDEX k8s_publication_groups_group ON k8s_publication_groups (group_id);

-- table k8s_publications
CREATE TABLE k8s_publications (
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
			updated_ms          INTEGER NOT NULL, source_namespace TEXT NOT NULL DEFAULT '',
			UNIQUE (cluster_id, namespace, service)
		) STRICT;

-- table key_rotation_signatures
CREATE TABLE key_rotation_signatures (
			node_id        TEXT NOT NULL REFERENCES key_rotations (node_id) ON DELETE CASCADE,
			voter_id       TEXT NOT NULL,
			signature      BLOB NOT NULL,
			vote_signature BLOB,
			PRIMARY KEY (node_id, voter_id)
		) STRICT;

-- table key_rotations
CREATE TABLE key_rotations (
			node_id      TEXT PRIMARY KEY REFERENCES nodes (id),
			network_id   TEXT NOT NULL REFERENCES networks (id),
			requested_ms INTEGER NOT NULL,
			keys         BLOB, -- sign.v1.Signed NodeKeys; NULL: requested, not proposed yet
			manifest     BLOB, -- sign.v1.Signed: the proposed manifest and its signatures
			proposed_ms  INTEGER
		) STRICT;

-- table logout_tokens
CREATE TABLE logout_tokens (
			idp_id     TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			jti        TEXT NOT NULL,
			expires_ms INTEGER NOT NULL,
			PRIMARY KEY (idp_id, jti)
		) STRICT, WITHOUT ROWID;

-- view machine_identities
CREATE VIEW machine_identities (id, network_id, kind, name, key_id, public_key, expires_ms, revoked_ms) AS
			SELECT id, network_id, 'proposer', name, key_id, public_key, expires_ms, revoked_ms FROM proposers
			UNION ALL SELECT id, network_id, 'gatekeeper', name, key_id, public_key, expires_ms, revoked_ms FROM gatekeepers;

-- table managed_scopes
CREATE TABLE managed_scopes (
			network_id   TEXT NOT NULL REFERENCES networks (id),
			type         TEXT NOT NULL,
			proposer_ids TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (network_id, type)
		) STRICT;

-- table manifest_signatures
CREATE TABLE manifest_signatures (
			change_set_id TEXT NOT NULL REFERENCES change_sets (id),
			node_id       TEXT NOT NULL REFERENCES nodes (id),
			signature     BLOB NOT NULL, vote_signature BLOB, -- magrathea.sign.v1.Signature
			PRIMARY KEY (change_set_id, node_id)
		) STRICT;

-- table manifests
CREATE TABLE manifests (
			network_id TEXT NOT NULL REFERENCES networks (id),
			version    INTEGER NOT NULL CHECK (version >= 1),
			signed     BLOB NOT NULL,
			body_hash  BLOB NOT NULL CHECK (length(body_hash) = 32),
			PRIMARY KEY (network_id, version)
		) STRICT;

-- table network_auth_methods
CREATE TABLE network_auth_methods (
			network_id TEXT NOT NULL REFERENCES networks (id),
			method     TEXT NOT NULL CHECK (method IN ('password', 'totp', 'webauthn', 'recovery', 'oidc')),
			PRIMARY KEY (network_id, method)
		) STRICT;

-- table networks
CREATE TABLE networks (
			id           TEXT PRIMARY KEY,
			name         TEXT NOT NULL UNIQUE,
			cidr4        TEXT NOT NULL,
			cidr6        TEXT NOT NULL,
			dns_zone     TEXT NOT NULL,
			cert_version INTEGER NOT NULL CHECK (cert_version = 2),
			created_ms   INTEGER NOT NULL
		, min_change_set_version INTEGER NOT NULL DEFAULT 1
			CHECK (min_change_set_version IN (1, 2)), credential_rotation_due INTEGER NOT NULL DEFAULT 0
			CHECK (credential_rotation_due IN (0, 1)), voter_management TEXT NOT NULL DEFAULT 'manual'
			CHECK (voter_management IN ('manual', 'automatic')), voter_target INTEGER NOT NULL DEFAULT 3 CHECK (voter_target IN (3, 5)), max_replica_staleness_ms INTEGER NOT NULL DEFAULT 0
			CHECK (max_replica_staleness_ms = -1 OR max_replica_staleness_ms = 0 OR max_replica_staleness_ms >= 3600000), otlp_endpoint TEXT NOT NULL DEFAULT '', unmanaged_max_lifetime_ms INTEGER NOT NULL DEFAULT 0
			CHECK (unmanaged_max_lifetime_ms >= 0), node_routing INTEGER NOT NULL DEFAULT 0 CHECK (node_routing IN (0, 1)), step_up_critical TEXT NOT NULL DEFAULT 'any' CHECK (step_up_critical IN ('any', 'webauthn', 'webauthn-high')), step_up_each_change INTEGER NOT NULL DEFAULT 0 CHECK (step_up_each_change IN (0, 1)), audit_retention_ms INTEGER NOT NULL DEFAULT 31536000000
			CHECK (audit_retention_ms >= 2592000000), backup_recipients TEXT NOT NULL DEFAULT '', device_feature_quota INTEGER NOT NULL DEFAULT 90
			CHECK (device_feature_quota BETWEEN 50 AND 100), device_feature_grace_ms INTEGER NOT NULL DEFAULT 864000000
			CHECK (device_feature_grace_ms >= 86400000), device_feature_step_ms INTEGER NOT NULL DEFAULT 0, restricted_ms INTEGER NOT NULL DEFAULT 604800000
			CHECK (restricted_ms BETWEEN 3600000 AND 7776000000), pending_expiry_ms INTEGER NOT NULL DEFAULT 2592000000
			CHECK (pending_expiry_ms >= 86400000), restricted_for_users INTEGER NOT NULL DEFAULT 0
			CHECK (restricted_for_users IN (0, 1)), device_expiry_step_ms INTEGER NOT NULL DEFAULT 0, debug_allowed INTEGER NOT NULL DEFAULT 1 CHECK (debug_allowed IN (0, 1)), presence INTEGER NOT NULL DEFAULT 1 CHECK (presence IN (0, 1)), identity_rules TEXT NOT NULL DEFAULT '', request_access INTEGER NOT NULL DEFAULT 0 CHECK (request_access IN (0, 1)), oidc_role_device TEXT NOT NULL DEFAULT 'role-waits'
			CHECK (oidc_role_device IN ('role-waits', 'device-waits', 'none')), path_reports INTEGER NOT NULL DEFAULT 0 CHECK (path_reports IN (0, 1)), path_history_ms INTEGER NOT NULL DEFAULT 0 CHECK (path_history_ms >= 0), idle_user_ms INTEGER NOT NULL DEFAULT 2592000000 CHECK (idle_user_ms >= 0), idle_service_ms INTEGER NOT NULL DEFAULT 0 CHECK (idle_service_ms >= 0), confirm_user_ms INTEGER NOT NULL DEFAULT 15552000000 CHECK (confirm_user_ms >= 0), confirm_service_ms INTEGER NOT NULL DEFAULT 0 CHECK (confirm_service_ms >= 0), idle_start_ms INTEGER NOT NULL DEFAULT 0 CHECK (idle_start_ms >= 0), consent_step_ms INTEGER NOT NULL DEFAULT 0, oidc_local_credentials TEXT NOT NULL DEFAULT 'permitted'
			CHECK (oidc_local_credentials IN ('refused', 'permitted')), backup_enabled INTEGER NOT NULL DEFAULT 0, backup_interval_ms INTEGER NOT NULL DEFAULT 86400000, backup_max_age_ms INTEGER NOT NULL DEFAULT 172800000, backup_waiting_ms INTEGER NOT NULL DEFAULT 259200000, backup_step_ms INTEGER NOT NULL DEFAULT 0, backup_run_ms INTEGER NOT NULL DEFAULT 0, credential_pubkey BLOB, approval_requirements BLOB, wireguard_cidr4 TEXT NOT NULL DEFAULT '', wireguard_cidr6 TEXT NOT NULL DEFAULT '', wireguard_max_lifetime_ms INTEGER NOT NULL DEFAULT 0
			CHECK (wireguard_max_lifetime_ms BETWEEN 0 AND 7776000000), wireguard_peers_per_user INTEGER NOT NULL DEFAULT 3
			CHECK (wireguard_peers_per_user BETWEEN 0 AND 100), device_services TEXT NOT NULL DEFAULT 'off'
			CHECK (device_services IN ('off', 'profiles', 'all')), device_limit INTEGER NOT NULL DEFAULT 20 CHECK (device_limit >= 0), identity_cert_from_ms INTEGER, identity_epoch_last INTEGER NOT NULL DEFAULT 0 CHECK (identity_epoch_last >= 0)) STRICT;

-- table node_cas
CREATE TABLE node_cas (
			fingerprint  BLOB PRIMARY KEY,
			network_id   TEXT NOT NULL REFERENCES networks (id),
			node_id      TEXT NOT NULL REFERENCES nodes (id),
			certificate  BLOB NOT NULL,
			not_after_ms INTEGER NOT NULL,
			state        TEXT NOT NULL CHECK (state IN ('active', 'retiring', 'removed', 'compromised'))
		, since_ms INTEGER) STRICT;

-- index node_cas_node
CREATE INDEX node_cas_node ON node_cas (node_id);

-- table node_certs
CREATE TABLE node_certs (
			node_id TEXT PRIMARY KEY REFERENCES nodes (id),
			signed  BLOB NOT NULL -- sign.v1.Signed NodeCert of the offline root for the current node key
		) STRICT;

-- table node_endpoints
CREATE TABLE node_endpoints (
			node_id  TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
			endpoint TEXT NOT NULL, retired_until_ms INTEGER,
			PRIMARY KEY (node_id, endpoint)
		) STRICT;

-- table node_groups
CREATE TABLE node_groups (
			node_id  TEXT NOT NULL REFERENCES nodes (id),
			group_id TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (node_id, group_id)
		) STRICT;

-- index node_groups_group
CREATE INDEX node_groups_group ON node_groups (group_id);

-- table node_keys
CREATE TABLE node_keys (
			node_id            TEXT PRIMARY KEY REFERENCES nodes (id),
			rotated_ms         INTEGER NOT NULL,
			prev_tls_spki_hash BLOB NOT NULL
		) STRICT;

-- table node_versions
CREATE TABLE node_versions (
			node_id        TEXT PRIMARY KEY REFERENCES nodes (id),
			binary_version TEXT NOT NULL,
			features       TEXT NOT NULL, -- sorted, one feature on each line
			reported_index INTEGER NOT NULL
		, signer_state TEXT NOT NULL DEFAULT '', key_protection TEXT NOT NULL DEFAULT '') STRICT;

-- table nodes
CREATE TABLE nodes (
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
			created_ms    INTEGER NOT NULL, credential_share_pubkey BLOB CHECK (length(credential_share_pubkey) = 32), strict_outbound INTEGER NOT NULL DEFAULT 0 CHECK (strict_outbound IN (0, 1)), relay INTEGER NOT NULL DEFAULT 0 CHECK (relay IN (0, 1)), nebula_pubkey BLOB CHECK (nebula_pubkey IS NULL OR length(nebula_pubkey) = 32),
			UNIQUE (network_id, name)
		) STRICT;

-- table oidc_web_codes
CREATE TABLE oidc_web_codes (
			state_hash BLOB PRIMARY KEY CHECK (length(state_hash) = 32),
			idp_id     TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			sealed     BLOB NOT NULL,
			expires_ms INTEGER NOT NULL
		) STRICT, WITHOUT ROWID;

-- table passkey_keys
CREATE TABLE passkey_keys (
			record_id     TEXT PRIMARY KEY REFERENCES credentials (id) ON DELETE CASCADE,
			user_id       TEXT NOT NULL REFERENCES users (id),
			credential_id BLOB NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 1 AND 1023),
			public_key    BLOB NOT NULL CHECK (length(public_key) BETWEEN 1 AND 1023)
		) STRICT;

-- table pending_activations
CREATE TABLE pending_activations (
			network_id    TEXT NOT NULL REFERENCES networks (id),
			object_type   TEXT NOT NULL CHECK (object_type IN ('backup_target', 'backup_recipients', 'approvals')),
			object_id     TEXT NOT NULL,
			value         BLOB NOT NULL,
			previous      BLOB,
			until_ms      INTEGER NOT NULL,
			change_set_id TEXT NOT NULL,
			created_ms    INTEGER NOT NULL,
			PRIMARY KEY (network_id, object_type, object_id)
		) STRICT;

-- table policies
CREATE TABLE policies (
			network_id TEXT PRIMARY KEY REFERENCES networks (id),
			text       TEXT NOT NULL,
			revision   INTEGER NOT NULL
		) STRICT;

-- table profile_groups
CREATE TABLE profile_groups (
			profile_id TEXT NOT NULL REFERENCES profiles (id) ON DELETE CASCADE,
			group_id   TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
			PRIMARY KEY (profile_id, group_id)
		) STRICT;

-- table profiles
CREATE TABLE profiles (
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
		, debug_permitted INTEGER NOT NULL DEFAULT 0 CHECK (debug_permitted IN (0, 1)), idle_ms INTEGER CHECK (idle_ms >= 0), confirm_ms INTEGER CHECK (confirm_ms >= 0)) STRICT;

-- index profiles_name
CREATE UNIQUE INDEX profiles_name ON profiles (network_id, name) WHERE deleted_ms IS NULL;

-- table proposers
CREATE TABLE proposers (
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
		) STRICT;

-- table refresher_lease
CREATE TABLE refresher_lease (
			network_id TEXT PRIMARY KEY REFERENCES networks (id),
			node_id    TEXT NOT NULL REFERENCES nodes (id),
			until_ms   INTEGER NOT NULL
		) STRICT, WITHOUT ROWID;

-- table report_read_devices
CREATE TABLE report_read_devices (
			read_id   TEXT NOT NULL REFERENCES report_reads (id) ON DELETE CASCADE,
			device_id TEXT NOT NULL,
			PRIMARY KEY (read_id, device_id)
		) STRICT;

-- index report_read_devices_device
CREATE INDEX report_read_devices_device ON report_read_devices (device_id);

-- table report_reads
CREATE TABLE report_reads (
			id          TEXT PRIMARY KEY,
			network_id  TEXT NOT NULL REFERENCES networks (id),
			user_id     TEXT NOT NULL,
			origin      TEXT NOT NULL,
			all_devices INTEGER NOT NULL CHECK (all_devices IN (0, 1)),
			classes     TEXT NOT NULL, -- separated by commas
			from_ms     INTEGER NOT NULL,
			to_ms       INTEGER NOT NULL,
			created_ms  INTEGER NOT NULL
		) STRICT;

-- table report_windows
CREATE TABLE report_windows (
			network_id   TEXT NOT NULL REFERENCES networks (id),
			day_ms       INTEGER NOT NULL,
			document_id  TEXT NOT NULL,
			version_hash BLOB NOT NULL,
			class        TEXT NOT NULL,
			payload      BLOB NOT NULL, -- raft.v1.ReportWindowClass
			retention_ms INTEGER NOT NULL CHECK (retention_ms > 0),
			PRIMARY KEY (network_id, day_ms, version_hash, class)
		) STRICT;

-- view restricted_devices
CREATE VIEW restricted_devices (device_id) AS
			SELECT id FROM devices WHERE consent_restricted_ms IS NOT NULL
			UNION SELECT c.device_id FROM gatekeeper_causes c WHERE c.device_id NOT IN (SELECT device_id FROM device_exempt);

-- table revisions
CREATE TABLE revisions (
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
		) STRICT;

-- table role_states
CREATE TABLE role_states (
				user_id  TEXT NOT NULL REFERENCES users (id),
				role     TEXT NOT NULL,
				state    TEXT NOT NULL CHECK (state IN ('pending', 'lapsed', 'review')),
				since_ms INTEGER NOT NULL,
				PRIMARY KEY (user_id, role)
			) STRICT;

-- table rollouts
CREATE TABLE rollouts (
			network_id  TEXT PRIMARY KEY REFERENCES networks (id),
			start_index INTEGER NOT NULL, -- the Raft index of the change
			revision    INTEGER NOT NULL,
			started_ms  INTEGER NOT NULL,
			canaries    TEXT NOT NULL,    -- host IDs, one on each line
			held        TEXT NOT NULL,    -- the other affected host IDs, one on each line
			state       TEXT NOT NULL CHECK (state IN ('canary', 'halted', 'done')),
			reason      TEXT NOT NULL DEFAULT ''
		) STRICT;

-- table route_gateways
CREATE TABLE route_gateways (
			route_id  TEXT NOT NULL REFERENCES routes (id) ON DELETE CASCADE,
			device_id TEXT NOT NULL REFERENCES devices (id),
			weight    INTEGER NOT NULL CHECK (weight BETWEEN 1 AND 100),
			PRIMARY KEY (route_id, device_id)
		) STRICT;

-- index route_gateways_device
CREATE INDEX route_gateways_device ON route_gateways (device_id);

-- table route_node_gateways
CREATE TABLE route_node_gateways (
			route_id TEXT NOT NULL REFERENCES routes (id) ON DELETE CASCADE,
			node_id  TEXT NOT NULL REFERENCES nodes (id),
			weight   INTEGER NOT NULL CHECK (weight BETWEEN 1 AND 100),
			PRIMARY KEY (route_id, node_id)
		) STRICT;

-- table routes
CREATE TABLE routes (
			id               TEXT PRIMARY KEY,
			network_id       TEXT NOT NULL REFERENCES networks (id),
			name             TEXT NOT NULL,
			cidrs            TEXT NOT NULL, -- sorted, one CIDR on each line
			routed           INTEGER NOT NULL CHECK (routed IN (0, 1)),
			site_connections INTEGER NOT NULL CHECK (site_connections IN (0, 1)),
			created_ms       INTEGER NOT NULL,
			UNIQUE (network_id, name)
		) STRICT;

-- table rule_memberships
CREATE TABLE rule_memberships (
			user_id  TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			group_id TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
			state    TEXT NOT NULL CHECK (state IN ('member', 'proposed', 'rejected')),
			since_ms INTEGER NOT NULL,
			PRIMARY KEY (user_id, group_id)
		) STRICT, WITHOUT ROWID;

-- table scim_deactivations
CREATE TABLE scim_deactivations (
			idp_id  TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			at_ms   INTEGER NOT NULL
		) STRICT;

-- index scim_deactivations_at
CREATE INDEX scim_deactivations_at ON scim_deactivations (idp_id, at_ms);

-- table scim_groups
CREATE TABLE scim_groups (
			id           TEXT PRIMARY KEY,
			idp_id       TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			display_name TEXT NOT NULL,
			external_id  TEXT NOT NULL,
			created_ms   INTEGER NOT NULL,
			updated_ms   INTEGER NOT NULL,
			UNIQUE (idp_id, display_name)
		) STRICT;

-- table scim_held
CREATE TABLE scim_held (
			user_id TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
			idp_id  TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			held_ms INTEGER NOT NULL
		) STRICT;

-- table scim_members
CREATE TABLE scim_members (
			group_id TEXT NOT NULL REFERENCES scim_groups (id) ON DELETE CASCADE,
			user_id  TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			PRIMARY KEY (group_id, user_id)
		) STRICT, WITHOUT ROWID;

-- index scim_members_user
CREATE INDEX scim_members_user ON scim_members (user_id);

-- table scim_requests
CREATE TABLE scim_requests (
			id         TEXT PRIMARY KEY,
			expires_ms INTEGER NOT NULL
		) STRICT;

-- table scim_tokens
CREATE TABLE scim_tokens (
			idp_id     TEXT PRIMARY KEY REFERENCES idps (id) ON DELETE CASCADE,
			token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
			created_ms INTEGER NOT NULL
		) STRICT;

-- table scim_users
CREATE TABLE scim_users (
			user_id    TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
			idp_id     TEXT NOT NULL REFERENCES idps (id) ON DELETE CASCADE,
			user_name  TEXT NOT NULL,
			active     INTEGER NOT NULL CHECK (active IN (0, 1)),
			created_ms INTEGER NOT NULL,
			updated_ms INTEGER NOT NULL
		) STRICT;

-- index scim_users_name
CREATE INDEX scim_users_name ON scim_users (idp_id, user_name);

-- table seal_times
CREATE TABLE seal_times (
			node_id TEXT PRIMARY KEY,
			time_ms INTEGER NOT NULL
		) STRICT, WITHOUT ROWID;

-- table service_groups
CREATE TABLE service_groups (
			service_id TEXT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
			group_id   TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (service_id, group_id)
		) STRICT, WITHOUT ROWID;

-- table service_identities
CREATE TABLE service_identities (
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
		, signing_pubkey BLOB CHECK (length(signing_pubkey) = 32)) STRICT;

-- index service_identities_device
CREATE INDEX service_identities_device ON service_identities (device_id);

-- index service_identities_host
CREATE UNIQUE INDEX service_identities_host ON service_identities (service_id, device_id)
			WHERE removed_ms IS NULL;

-- index service_identities_name
CREATE UNIQUE INDEX service_identities_name ON service_identities (network_id, name) WHERE removed_ms IS NULL;

-- table service_names
CREATE TABLE service_names (
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			service_id TEXT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
			PRIMARY KEY (network_id, name)
		) STRICT, WITHOUT ROWID;

-- table service_offer_groups
CREATE TABLE service_offer_groups (
			network_id  TEXT NOT NULL,
			target_kind TEXT NOT NULL,
			target_id   TEXT NOT NULL,
			group_id    TEXT NOT NULL REFERENCES groups (id),
			PRIMARY KEY (network_id, target_kind, target_id, group_id),
			FOREIGN KEY (network_id, target_kind, target_id) REFERENCES service_offers (network_id, target_kind, target_id)
				ON DELETE CASCADE
		) STRICT, WITHOUT ROWID;

-- table service_offers
CREATE TABLE service_offers (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			target_kind TEXT NOT NULL CHECK (target_kind IN ('profile', 'group')),
			target_id   TEXT NOT NULL,
			own         INTEGER NOT NULL CHECK (own IN (0, 1)),
			max         INTEGER NOT NULL CHECK (max BETWEEN 1 AND 100),
			lifetime_ms INTEGER NOT NULL CHECK (lifetime_ms >= 0),
			approval    TEXT NOT NULL CHECK (approval IN ('admin', 'none')),
			zone_names  TEXT NOT NULL DEFAULT '', identity INTEGER NOT NULL DEFAULT 0 CHECK (identity IN (0, 1)), identity_strict INTEGER NOT NULL DEFAULT 0
			CHECK (identity_strict IN (0, 1)),
			PRIMARY KEY (network_id, target_kind, target_id),
			CHECK (target_kind = 'group' OR own = 0),
			CHECK (target_kind = 'profile' OR (zone_names = '' AND lifetime_ms > 0))
		) STRICT;

-- table service_requests
CREATE TABLE service_requests (
			device_id   TEXT PRIMARY KEY REFERENCES devices (id),
			last_ms     INTEGER NOT NULL,
			window_ms   INTEGER NOT NULL,
			count       INTEGER NOT NULL CHECK (count >= 0)
		) STRICT, WITHOUT ROWID;

-- table services
CREATE TABLE services (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			name       TEXT NOT NULL,
			source     TEXT NOT NULL CHECK (source IN ('admin', 'device')),
			ports      TEXT NOT NULL CHECK (ports <> ''),
			own        INTEGER NOT NULL DEFAULT 0 CHECK (own IN (0, 1)),
			state      TEXT NOT NULL CHECK (state IN ('pending', 'active', 'stopped', 'removed')),
			created_ms INTEGER NOT NULL,
			end_ms     INTEGER NOT NULL DEFAULT 0,
			removed_ms INTEGER, lifetime_ms INTEGER NOT NULL DEFAULT 0 CHECK (lifetime_ms >= 0), pending_names TEXT NOT NULL DEFAULT '', identity INTEGER NOT NULL DEFAULT 0 CHECK (identity IN (0, 1)), identity_strict INTEGER NOT NULL DEFAULT 0 CHECK (identity_strict IN (0, 1)),
			CHECK ((state = 'removed') = (removed_ms IS NOT NULL))
		) STRICT;

-- index services_admin_name
CREATE UNIQUE INDEX services_admin_name ON services (network_id, name) WHERE source = 'admin' AND
			state <> 'removed';

-- table session_revocations
CREATE TABLE session_revocations (
			session_id TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			revoked_ms INTEGER NOT NULL,
			expires_ms INTEGER NOT NULL
		) STRICT;

-- index session_revocations_expiry
CREATE INDEX session_revocations_expiry ON session_revocations (expires_ms);

-- table settings
CREATE TABLE settings (
			network_id TEXT NOT NULL REFERENCES networks (id),
			layer      TEXT NOT NULL CHECK (layer IN ('network', 'profile', 'group', 'device')),
			target_id  TEXT NOT NULL, -- empty for the layer network
			key        TEXT NOT NULL,
			value      TEXT NOT NULL, -- JSON; empty: no value in this layer
			rule       TEXT NOT NULL CHECK (rule IN ('', 'simple', 'advanced', 'locked')),
			priority   INTEGER NOT NULL,
			PRIMARY KEY (network_id, layer, target_id, key),
			CHECK (value <> '' OR rule <> '')
		) STRICT;

-- table tokens
CREATE TABLE tokens (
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
			revoked_ms    INTEGER, proof_pubkey BLOB CHECK (proof_pubkey IS NULL OR length(proof_pubkey) = 32), host_number INTEGER CHECK (host_number IS NULL OR host_number >= 0), replaces_device_id TEXT REFERENCES devices (id),
			CHECK ((kind = 'user' AND user_id IS NOT NULL AND profile_id IS NULL)
				OR (kind = 'profile' AND profile_id IS NOT NULL AND user_id IS NULL))
		) STRICT;

-- table unmanaged_devices
CREATE TABLE unmanaged_devices (
			device_id         TEXT PRIMARY KEY REFERENCES devices (id),
			lifetime_ms       INTEGER NOT NULL CHECK (lifetime_ms > 0),
			issue_until_ms    INTEGER NOT NULL, -- the window of AuthorizeUnmanagedCertificate (0: none)
			issue_lifetime_ms INTEGER NOT NULL  -- the lifetime of that authorization
		) STRICT;

-- table user_groups
CREATE TABLE user_groups (
			user_id  TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			group_id TEXT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
			PRIMARY KEY (user_id, group_id)
		) STRICT;

-- index user_groups_group
CREATE INDEX user_groups_group ON user_groups (group_id);

-- table user_idp_values
CREATE TABLE user_idp_values (
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			value   TEXT NOT NULL,
			PRIMARY KEY (user_id, value)
		) STRICT, WITHOUT ROWID;

-- table user_roles
CREATE TABLE user_roles (
			user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			role    TEXT NOT NULL,
			PRIMARY KEY (user_id, role)
		) STRICT;

-- index user_roles_role
CREATE INDEX user_roles_role ON user_roles (role);

-- table users
CREATE TABLE users (
			id           TEXT PRIMARY KEY,
			network_id   TEXT NOT NULL REFERENCES networks (id),
			login        TEXT NOT NULL,
			display_name TEXT NOT NULL,
			email        TEXT,
			kind         TEXT NOT NULL CHECK (kind IN ('local', 'oidc')),
			state        TEXT NOT NULL CHECK (state IN ('invited', 'active', 'disabled')),
			created_ms   INTEGER NOT NULL, deleted_ms INTEGER, removed_login TEXT, idp_id TEXT REFERENCES idps (id), idp_key TEXT, sessions_after_ms INTEGER NOT NULL DEFAULT 0, idle_ms INTEGER CHECK (idle_ms >= 0), confirm_ms INTEGER CHECK (confirm_ms >= 0), device_limit INTEGER CHECK (device_limit >= 0),
			UNIQUE (network_id, login)
		) STRICT;

-- index users_idp_key
CREATE UNIQUE INDEX users_idp_key ON users (idp_id, idp_key) WHERE idp_id IS NOT NULL;

-- table voter_recommendations
CREATE TABLE voter_recommendations (
			network_id      TEXT PRIMARY KEY REFERENCES networks (id),
			promote_node_id TEXT NOT NULL REFERENCES nodes (id),
			voter_node_id   TEXT REFERENCES nodes (id),
			reason          TEXT NOT NULL,
			since_ms        INTEGER NOT NULL,
			made_by         TEXT NOT NULL REFERENCES nodes (id)
		) STRICT;

-- table webhook_events
CREATE TABLE webhook_events (
			id         TEXT PRIMARY KEY,
			network_id TEXT NOT NULL REFERENCES networks (id),
			kind       TEXT NOT NULL,
			time_ms    INTEGER NOT NULL,
			objects    TEXT NOT NULL,
			node_id    TEXT NOT NULL DEFAULT '',
			state      TEXT NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'delivered', 'failed')),
			done_ms    INTEGER
		) STRICT;

-- index webhook_events_state
CREATE INDEX webhook_events_state ON webhook_events (state, time_ms);

-- table webhook_lease
CREATE TABLE webhook_lease (
			network_id TEXT PRIMARY KEY REFERENCES networks (id),
			node_id    TEXT NOT NULL,
			until_ms   INTEGER NOT NULL
		) STRICT;

-- table webhooks
CREATE TABLE webhooks (
			network_id    TEXT PRIMARY KEY REFERENCES networks (id),
			url           TEXT NOT NULL,
			events        TEXT NOT NULL,
			sealed_secret BLOB NOT NULL,
			set_ms        INTEGER NOT NULL,
			sealed_url    BLOB NOT NULL
		) STRICT;

-- table wireguard_bridges
CREATE TABLE wireguard_bridges (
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
		) STRICT;

-- index wireguard_bridges_device
CREATE UNIQUE INDEX wireguard_bridges_device ON wireguard_bridges (device_id)
			WHERE deleted_ms IS NULL AND device_id IS NOT NULL;

-- index wireguard_bridges_name
CREATE UNIQUE INDEX wireguard_bridges_name ON wireguard_bridges (network_id, name) WHERE deleted_ms IS NULL;

-- index wireguard_bridges_node
CREATE UNIQUE INDEX wireguard_bridges_node ON wireguard_bridges (node_id)
			WHERE deleted_ms IS NULL AND node_id IS NOT NULL;

-- table wireguard_offers
CREATE TABLE wireguard_offers (
			network_id  TEXT NOT NULL REFERENCES networks (id),
			target_kind TEXT NOT NULL CHECK (target_kind IN ('profile', 'group')),
			target_id   TEXT NOT NULL,
			bridge_ids  TEXT NOT NULL CHECK (bridge_ids <> ''),
			groups      TEXT NOT NULL CHECK (groups IN ('none', 'inherit')),
			approval    TEXT NOT NULL CHECK (approval IN ('admin', 'none')),
			PRIMARY KEY (network_id, target_kind, target_id)
		) STRICT;

-- table wireguard_peers
CREATE TABLE wireguard_peers (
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
		) STRICT;

-- index wireguard_peers_bridge
CREATE INDEX wireguard_peers_bridge ON wireguard_peers (bridge_id, host);

-- index wireguard_peers_key
CREATE UNIQUE INDEX wireguard_peers_key ON wireguard_peers (network_id, public_key);

-- index wireguard_peers_owner
CREATE INDEX wireguard_peers_owner ON wireguard_peers (owner_user_id);

-- table workload_classes
CREATE TABLE workload_classes (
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
			updated_ms              INTEGER NOT NULL, identity_strict INTEGER NOT NULL DEFAULT 0
			CHECK (identity_strict IN (0, 1)),
			UNIQUE (network_id, name),
			CHECK ((k8s_cluster_id IS NULL) = (k8s_namespace = '') AND (k8s_namespace = '') = (k8s_service_account = '')
				AND (k8s_service_account = '') = (k8s_service_account_uid = ''))
		) STRICT;

-- index workload_classes_k8s
CREATE INDEX workload_classes_k8s ON workload_classes (k8s_cluster_id) WHERE k8s_cluster_id IS NOT NULL;

-- table workload_instances
CREATE TABLE workload_instances (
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
		) STRICT;

-- table workload_revoked_pods
CREATE TABLE workload_revoked_pods (
			class_id   TEXT NOT NULL REFERENCES workload_classes (id) ON DELETE CASCADE,
			pod_uid    TEXT NOT NULL,
			revoked_ms INTEGER NOT NULL,
			PRIMARY KEY (class_id, pod_uid)
		) STRICT;

-- table workload_tokens
CREATE TABLE workload_tokens (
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
		) STRICT;

-- index workload_tokens_class
CREATE INDEX workload_tokens_class ON workload_tokens (class_id);

