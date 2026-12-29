# ADR-0022: Opt-in debug mode for clients

- Status: Accepted; in part superseded by ADR-0077 (a session under a grant) and ADR-0096 (a required debug grant)
- Date: 2026-11-22

## Context

Admins and developers need to examine the state of clients. The privacy of users and the security of devices
must stay protected.

## Decision

- The user of the device enables debug mode on the device. An admin can only request it. For service devices,
  the admin can enable it if the profile permits it.
- Debug mode has a time limit (default 4 hours) and a scope (state, network, logs, metrics).
- Debug mode is read-only. It never includes keys, tokens, traffic content or remote commands.
- The queries go through the existing connection of the agent. The client shows each query. The server records
  each query in the audit log.
- Dev builds (build tag `dev`) can apply changes without review on a dev network. Release builds cannot.

## Consequences

- Good diagnosis without a permanent remote access to clients.
- The debug data is untrusted (ADR-0014).
- Each debug function needs a redaction of secrets.

## Related ideas

- IDEA-0038 (consent documents): a debug grant that the user accepts at the join would change "the user enables
  debug mode; an admin can only request it" for user devices. That needs a new ADR.
- IDEA-0058 (the time of the first connect): the values of each peer in the scope `network` of a debug session.
- IDEA-0059 (a faster first connect): the debug mode shows the data of its measurement.
- IDEA-0073 (the answer of an earlier debug query): the frontends show an answer that the state keeps.
- IDEA-0074 (a debug query that waits for an offline device): a longer wait in the life of a query.
- IDEA-0075 (a local diagnostic capture): more data, but only local on the device; no change of this decision.
