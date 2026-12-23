-- table local_audit_events
CREATE TABLE local_audit_events (
			id            TEXT PRIMARY KEY,
			time_ms       INTEGER NOT NULL,
			payload       BLOB NOT NULL,
			replicated_ms INTEGER
		) STRICT;

-- index local_audit_events_pending
CREATE INDEX local_audit_events_pending ON local_audit_events (time_ms) WHERE replicated_ms IS NULL;

-- table local_audit_export
CREATE TABLE local_audit_export (
			sink TEXT PRIMARY KEY,
			seq  INTEGER NOT NULL
		) STRICT;

-- table local_issued_certs
CREATE TABLE local_issued_certs (
			fingerprint   BLOB PRIMARY KEY,
			payload       BLOB NOT NULL,
			created_ms    INTEGER NOT NULL,
			replicated_ms INTEGER
		) STRICT;

-- index local_issued_certs_pending
CREATE INDEX local_issued_certs_pending ON local_issued_certs (created_ms) WHERE replicated_ms IS NULL;

-- table local_postures
CREATE TABLE local_postures (
			device_id     TEXT PRIMARY KEY,
			payload       BLOB NOT NULL, -- raft.v1.DevicePosture
			reported_ms   INTEGER NOT NULL,
			replicated_ms INTEGER
		) STRICT;

-- index local_postures_pending
CREATE INDEX local_postures_pending ON local_postures (reported_ms) WHERE replicated_ms IS NULL;

-- table local_queue
CREATE TABLE local_queue (
			seq          INTEGER PRIMARY KEY AUTOINCREMENT,
			command_type INTEGER NOT NULL,
			payload      BLOB NOT NULL,
			created_ms   INTEGER NOT NULL,
			committed_ms INTEGER
		, error TEXT) STRICT;

-- table local_report_seq
CREATE TABLE local_report_seq (
			device_id TEXT PRIMARY KEY,
			seq       INTEGER NOT NULL
		) STRICT;

-- table local_reports
CREATE TABLE local_reports (
			device_id    TEXT NOT NULL,
			user_id      TEXT NOT NULL,
			document_id  TEXT NOT NULL,
			version_hash BLOB NOT NULL,
			class        TEXT NOT NULL,
			received_ms  INTEGER NOT NULL,
			retention_ms INTEGER NOT NULL,
			payload      BLOB NOT NULL -- sign.v1.DeviceReport with only this class
		) STRICT;

-- index local_reports_device
CREATE INDEX local_reports_device ON local_reports (device_id, received_ms);

-- index local_reports_time
CREATE INDEX local_reports_time ON local_reports (received_ms);

-- table local_revocations
CREATE TABLE local_revocations (
			device_id    TEXT PRIMARY KEY,
			revocation   BLOB,
			by_user      TEXT NOT NULL,
			created_ms   INTEGER NOT NULL,
			committed_ms INTEGER,
			error        TEXT
		) STRICT;

-- table sqlite_sequence
CREATE TABLE sqlite_sequence(name,seq);

