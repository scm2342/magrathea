# ADR-0104: The identity of the caller from the certificate, with rows only for changed callers

- Status: Proposed
- Date: 2027-01-01

## Context

ADR-0095 gives the backend of a service the identity of the caller: the kind, the device, the login and the groups
of the audience of the service. The server nodes put a table of the callers into the configuration of the host: one
row for each device or node in the audience, with its Nebula public key. The proxy gives an identity only when the
certificate of the tunnel confirms the row (the name, the key, the login), and the groups are the groups of the row
that the certificate also has (R-01, R-02 of plan 64). Thus the table can only remove rights.

Plan 74 step f sets a limit of 2000 rows for each table (`fsm.MaxIdentityCallers`), for the size of the
configuration. Over the limit, the host gets no table, and each caller is `unknown`. Only the review of a Kubernetes
change refuses more callers. An enrollment can go over the limit without a change set. No alert, no webhook event and
no metric tells an admin. A backend that decides by group then sees all users as "no user". The growth of the
network alone causes this failure (the owner, 2027-01-01).

The facts in the code:

1. The certificate and the table have the same source: `statemodel.Groups` gives `cert_groups` of the configuration
   and the groups of the rows. A certificate has the name `<device>.<login>.<zone>` or `<device>.<zone>`, exactly one
   `u:<login>` for a device of a user, the system groups (`mg:member`, `mg:service`, `mg:device-service`,
   `mg:wireguard-bridge`, `mg:new-device`, `mg:restricted`, `mg:bootstrap`) and the public key. A node certificate
   has the node ID, not the node name.
2. A change of the groups of a device changes `cert_groups`, and its agent renews at once (`groupsMatch`,
   `internal/agent/loop.go`). A device that does not renew (a modified client, a device offline) keeps the old
   certificate.
3. `NotBefore` of a certificate is one hour before the issue (`pki.ClockTolerance`).
4. The signer of a node accepts each entitlement that a majority of the voters signed and that is not expired, also
   when a newer entitlement has fewer groups (`internal/signer/guard.go`). The signature is valid for 1.5 × the
   staleness limit (`statemodel.SignedValidity`), at most 30 days. Thus a node with an old replica can issue a
   certificate with a removed group after the removal.
5. The lifetimes differ: the device of a user approximately 32 hours (4/3 × (B + 2 min), B of the profile), a server
   node 30 days, an unmanaged client up to the value of its gate (for example 90 days).
6. Revoked, suspended, lapsed and restricted certificates are on the blocklist of each host: Nebula refuses the tunnel.
7. Only a Linux agent, a Kubernetes proxy and an instance of `libmagrathea-embed` run a proxy with the identity.
   Android, macOS, Windows and BSD are only callers.

For a caller whose rights did not become smaller in the last days, the certificate has the same data as its row. The
rows are necessary only for the callers whose rights became smaller, and for the kinds with long lifetimes.

## Decision

Proposed; for the review of the owner. A review by four agents (security, performance, resilience, alternatives) on
2027-01-01 rejected a first form with exceptions by time ("a certificate issued before T"): facts 3 and 4 break a
comparison with a time. This text has the form that the review recommended.

1. **Two paths on the proxy.** The configuration of the service has the mode `certificate` and a list of rows in
   the format of today (`ServiceCaller`).
   - When the list has a row for the source address, the proxy uses the rule of today (`callertable.Lookup`): the
     name and the key of the certificate must agree with the row, and the groups are row ∩ certificate.
   - When the list has no row for the source address, the identity comes from the certificate (item 2).
2. **The identity from the certificate.** The proxy gives an identity only when all of these are true:
   - the certificate has `mg:member` and no other `mg:` group (a positive mark: a future kind is `unknown`);
   - the name is exactly `<label>.<login>.<zone>` with exactly one `u:<login>`, or `<label>.<zone>` without `u:`,
     with the zone of the configuration;
   - the source address is an address of the certificate, not an address of its unsafe networks (a source behind a
     gateway or a bridge stays `unknown`);
   - for the audience `own` without the option, the login is the login of the configuration ("only this login").
   The groups are the groups of the certificate ∩ the groups of the audience of the service (in the configuration).
   A server node is never on this path: it always has a row (item 3).
3. **The rows** (the "override rows") are a function of the replicated state. Two server nodes make the same list,
   and the configuration agreement covers it. The list has a row for each of these callers:
   - each device whose entitlement lost a group, its name or its login in the window W, also when the device left
     the audience of the service. W is the longest signed validity of an entitlement + the longest lifetime of its
     certificate + `ClockTolerance` (approximately 3 days with the defaults). The state machine records the time of
     each reduction (a column, set by each command that makes `statemodel.Groups` or `CertName` of a device smaller).
     The row has the current rights; for a device that is not a caller any more, the row gives `unknown`;
   - each server node in the audience (30 days; the row also has the node name);
   - each unmanaged device in the audience (long lifetimes).
   The list does not depend on the issue logs or on the clock of a node: only on the state and the index of the
   reductions.
4. **The key.** On the path of item 2, the proxy does not compare the key with a recorded key. A holder of the key
   of a CA of a node (A6 with the key of the signer; a thief of a backup) can make a certificate for each login and
   each audience group. The firewall of each host has the same trust in that certificate today. An admin can mark a
   service `identity: strict`: then the host gets the table of today for all callers (with the key and the limit).
   This is the choice for a service with a small audience and a high damage. The owner accepted this on
   2027-01-01 (question 647).
5. **A mass change.** When the rows are more than the limit (for example after SCIM removed a group from 10,000
   users), the server nodes do not cut the list. They send one group entry "group G: only with a row" (the group comes
   only from a row, not from a certificate), and each device that keeps G gets a renewal trigger in its configuration
   (`renew_before_ms`, with a random delay of up to 10 minutes). The members that keep G get G back with their new
   certificate, in minutes, not hours. When the list is still over the limit, the host gets no identity (`waits:
   limit`), as today.
6. **No list never means no rows.** The configuration has the mode. A host without the mode `certificate` uses the
   table as today. An empty list in the mode `certificate` means "no row".
7. **The migration.** A new feature of the gate and a new capability of the host (`device/service-identity-cert`,
   also for the Kubernetes proxy and the library). A host with the capability gets the mode `certificate`; each other
   host gets the table of today, with the limit. The state of each service shows the mode. The table code stays until
   the oldest supported host has the capability. The wire format to the backend, `pkg/serviceid` and the signed
   identity of ADR-0101 do not change.
8. **Open connections.** After a new configuration, the proxy compares the identity of each open connection again
   and closes each connection whose identity changed (as ADR-0095 item 3).
9. **The alert, the webhook event and the warning of the review** for the state `waits: limit` of each kind come
   before this ADR, in the current release: a metric (the services in `waits` by reason, the rows against the limit),
   a Prometheus alert with a runbook section, the event at each change between `active` and `waits: limit` (from the
   leader), and a warning in the review of each change set that brings a service near the limit or over it.
10. ADR-0095 item 3 changes: "the identity comes from a table in the generation of the host" becomes "the identity
    comes from the certificate of the tunnel, limited by the audience of the service and by the rows of the callers
    whose rights became smaller". When this ADR is accepted, ADR-0095 gets the status "Superseded in item 3 by
    ADR-0104".

## Consequences

- The size of the configuration of a host depends on the changes in W, the server nodes and the unmanaged devices,
  not on the number of callers. A service can have each device of the network in its audience.
- The resilience stays: the proxy needs no server node at a connection. A host with an old configuration gives a
  new device or a new group its identity without a new configuration.
- A3 and A6 (without a CA key) get the same result as today: a certificate of an old node with a removed group meets
  the row of the device, and the row removes the group. A false server node can not leave out a row: the
  configuration agreement compares the list.
- The key pinning of R-02 stays only for the rows and for `identity: strict` (item 4). Plan 39 records the change for
  A6 with the key of a signer.
- The lookup on the proxy becomes a map by address, not a linear scan of the table.
- The test oracle: the builder of the table of today stays in the tests. For each certificate that is not expired,
  the identity of the new model must be a subset of the identity of the old model. A test lists each command type and
  checks that each reduction of `statemodel.Groups` or `CertName` records its time (as `TestParity` for MCP).

Open points:

- Block the old certificate of each group removal on the blocklist (the firewall and the identity end together)?
  Not part of this ADR (the owner, 2027-01-01, question 648): IDEA-0077.
- The groups from an IdP and from the identity rules in CEL: the review did not check that they are in
  `user_groups` before the certificate is issued.

## Related ideas

- IDEA-0057 (an SDK for the identity): easier; the host needs less data for the identity.
- IDEA-0077 (block the old certificate at each removal of a group): less necessary; the rows already remove the group
  from the identity, not from the firewall.
