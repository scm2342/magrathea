# ADR-0021: Change proposals and a versioned, audited configuration

- Status: Accepted
- Date: 2026-11-22

## Context

Changes from MCP sessions need a human review. Admins also need an audit trail and a rollback for all changes.
The review must show the real effects of a change.

## Decision

- Each change, from all frontends, is a change set: draft → proposed → approved → applied.
- Review in a Magrathea UI (TUI, web GUI, app, CLI). The review shows the diff and the effects that the compiler
  calculates (reachability diff, affected hosts, risk class).
- Risk classes with approval rules: self-approval, step-up, four-eyes. Critical changes need four-eyes.
- Each applied change set makes a revision. The revisions are a hash chain. Rollback is a new change set.

## Consequences

- All changes have the same audit path, with author, approvers and origin.
- Admins need more steps for changes. Low-risk changes stay one step.
- The compiler must calculate effects (reachability diff). This is new work in Phase 1.
- Approval needs quorum.
