# ADR-0008: Storage: hashicorp/raft with a SQLite state machine

- Status: Accepted
- Date: 2026-11-22

## Context

Admin writes must be strongly consistent. Renewals must operate on one node without quorum. The storage must be
embedded and without cgo. Refer to `plans/07-storage.md`.

## Decision

Use hashicorp/raft. The Raft log contains typed domain commands. Each node applies them to a local SQLite
database (`modernc.org/sqlite`). Renewals read the local database. Each node has an IP pool lease for enrollment
without quorum. Embedded etcd is the fallback.

## Consequences

- No other daemon. No cgo.
- SQL queries for the GUI and the TUI.
- We must write and test the state machine and the membership code (approximately 1–2k LOC).
- A storage interface makes a change to etcd possible.
