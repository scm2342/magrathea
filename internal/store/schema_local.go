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
	)},
}
