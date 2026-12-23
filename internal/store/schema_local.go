package store

// Schema of the node-local database (plans/07). The node writes it without quorum and sends its content to the
// cluster later in batched Raft commands. Rows are append-only; replicated_ms marks the rows that the cluster
// committed. Payloads are the protobuf messages of the batch commands (raft.v1.IssuedCert, raft.v1.AuditEvent).
var localMigrations = []Migration{
	{Version: 1, Name: "phase 1 local", Up: execAll(
		`CREATE TABLE local_issued_certs (
			fingerprint   BLOB PRIMARY KEY,
			payload       BLOB NOT NULL,
			created_ms    INTEGER NOT NULL,
			replicated_ms INTEGER
		) STRICT`,
		`CREATE INDEX local_issued_certs_pending ON local_issued_certs (created_ms) WHERE replicated_ms IS NULL`,
		`CREATE TABLE local_audit_events (
			id            TEXT PRIMARY KEY,
			time_ms       INTEGER NOT NULL,
			payload       BLOB NOT NULL,
			replicated_ms INTEGER
		) STRICT`,
		`CREATE INDEX local_audit_events_pending ON local_audit_events (time_ms) WHERE replicated_ms IS NULL`,
		// Commands made without quorum (for example `admin revoke --local`, plans/07). seq keeps the order.
		`CREATE TABLE local_queue (
			seq          INTEGER PRIMARY KEY AUTOINCREMENT,
			command_type INTEGER NOT NULL,
			payload      BLOB NOT NULL,
			created_ms   INTEGER NOT NULL,
			committed_ms INTEGER
		) STRICT`,
	)},
	// Release 0.6 (question 100): the reason when the cluster rejected a queued command.
	{Version: 2, Name: "queue errors", Up: execAll(
		`ALTER TABLE local_queue ADD COLUMN error TEXT`,
		// Revocations without quorum (plans/07): this node blocks the device at once and sends the signed
		// statement to the cluster when quorum returns. A revocation by root on the node has no statement: it stays
		// local until an admin revokes the device in the cluster.
		`CREATE TABLE local_revocations (
			device_id    TEXT PRIMARY KEY,
			revocation   BLOB,
			by_user      TEXT NOT NULL,
			created_ms   INTEGER NOT NULL,
			committed_ms INTEGER,
			error        TEXT
		) STRICT`,
	)},
	// Release 0.8 (plans/24, question 109): the last posture report of each device, until it is replicated.
	{Version: 3, Name: "postures", Up: execAll(
		`CREATE TABLE local_postures (
			device_id     TEXT PRIMARY KEY,
			payload       BLOB NOT NULL, -- raft.v1.DevicePosture
			reported_ms   INTEGER NOT NULL,
			replicated_ms INTEGER
		) STRICT`,
		`CREATE INDEX local_postures_pending ON local_postures (reported_ms) WHERE replicated_ms IS NULL`,
	)},
	// Release 0.14 (F22, F36 of the security review): the cursor of each audit export (internal/auditexport): the
	// number of the last event of this node that the sink took.
	{Version: 4, Name: "audit export", Up: execAll(
		`CREATE TABLE local_audit_export (
			sink TEXT PRIMARY KEY,
			seq  INTEGER NOT NULL
		) STRICT`,
	)},
	// Release 0.53 (plan 65 §3.6): the identified values of the reports of the devices that this node took, one row
	// for each class of a report (not in the Raft log, the snapshots or the backups), and the last sequence number of
	// each device.
	{Version: 5, Name: "reports", Up: execAll(
		`CREATE TABLE local_reports (
			device_id    TEXT NOT NULL,
			user_id      TEXT NOT NULL,
			document_id  TEXT NOT NULL,
			version_hash BLOB NOT NULL,
			class        TEXT NOT NULL,
			received_ms  INTEGER NOT NULL,
			retention_ms INTEGER NOT NULL,
			payload      BLOB NOT NULL -- sign.v1.DeviceReport with only this class
		) STRICT`,
		`CREATE INDEX local_reports_device ON local_reports (device_id, received_ms)`,
		`CREATE INDEX local_reports_time ON local_reports (received_ms)`,
		`CREATE TABLE local_report_seq (
			device_id TEXT PRIMARY KEY,
			seq       INTEGER NOT NULL
		) STRICT`,
	)},
}
