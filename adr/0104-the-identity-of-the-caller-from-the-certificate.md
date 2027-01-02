# ADR-0104: The identity of the caller from the certificate, with rows only for changed callers

- Status: Accepted (the owner, 2027-01-01, after two reviews)
- Date: 2027-01-01

## Context

ADR-0095 gives the backend of a service the identity of the caller: the kind, the device, the login and the groups
of the audience of the service. The server nodes put a table of the callers into the configuration of the host: one
row for each device or node in the audience, with its Nebula public key. The proxy gives an identity only when the
certificate of the tunnel confirms the row (the name, the key, the login), and the groups are the groups of the row
that the certificate also has (R-01, R-02 of plan 64). Thus the table can only remove rights. A caller without a row
is `unknown`.

Plan 74 step f sets a limit of 2000 rows for each table (`fsm.MaxIdentityCallers`), for the size of the
configuration. Over the limit, the host gets no table, and each caller is `unknown`. An enrollment can go over the
limit without a change set. A backend that decides by group then sees all users as "no user". The growth of the
network alone causes this failure (the owner, 2027-01-01). Since release 0.60, a metric, an alert, the webhook event
`alert.identity_limit` and a warning of the review report it; they do not prevent it.

The facts in the code:

1. The certificate and the table have the same source: `statemodel.Groups` gives `cert_groups` of the configuration
   and the groups of the rows. The groups of the identity rules and of SCIM are in `user_groups` in the same command
   (`internal/fsm/rulegroups.go`), thus also in the certificate. A certificate has the name `<device>.<login>.<zone>`
   or `<device>.<zone>`, exactly one `u:<login>` for a device of a user, the system groups (`mg:member`,
   `mg:service`, `mg:device-service`, `mg:wireguard-bridge`, `mg:new-device`, `mg:restricted`, `mg:bootstrap`; no
   other `mg:` group exists) and the public key. A node certificate has the node ID, not the node name.
2. A change of the groups of a device changes `cert_groups`, and its agent renews at once (`groupsMatch`,
   `internal/agent/loop.go`). A device that does not renew (a modified client, a device offline) keeps the old
   certificate.
3. `NotBefore` of a certificate is one hour before the issue (`pki.ClockTolerance`). A false node sets any
   `NotBefore`: the clock of its signer is its own.
4. The signer of a node accepts each entitlement that a majority of the voters signed and that is not expired, also
   when a newer entitlement has fewer groups, another name or another key (`internal/signer/guard.go`). The signature
   is valid for 1.5 × the staleness limit (`statemodel.SignedValidity`), at most 30 days. The state keeps the newest
   signature of each voter with its end (`entitlement_signatures.valid_until_ms`). Thus a node with an old replica,
   or a false node, can issue a certificate with an old right after the change.
5. The lifetimes differ: the device of a user approximately 32 hours (4/3 × (B + 2 min), B of the profile), a server
   node 30 days, an unmanaged client up to the value of its gate (for example 90 days).
6. The blocklist has the certificates of revoked, suspended and lapsed devices and of old key epochs, **but only the
   certificates in the issue logs** (`internal/server/config.go`, `blocklist`). A certificate that a node with an old
   replica issues after the revocation is not blocked until its log line replicates; a false node never sends it.
7. Today a device that no rule admits has no row (`policy.HostConfig.Admits`), also a source that only a rule with a
   CIDR admits. Each skipped device is `unknown`.
8. Only a Linux agent, a Kubernetes proxy and an instance of `libmagrathea-embed` run a proxy with the identity.
   Android, macOS, Windows and BSD are only callers.

For a caller whose entitlement did not become smaller recently, the certificate has the same data as its row. The
rows are necessary for the callers whose entitlement became smaller, and for the kinds with long lifetimes.

## Decision

Two reviews by agents on 2027-01-01 (first: four lenses; second: the whole
text) changed the text: no comparison with a time, the end of a row in the state, and an identity epoch for a mass
change (questions 647 to 650).

1. **Two paths on the proxy.** The configuration of the service has the mode `certificate` and a list of rows in
   the format of today (`ServiceCaller`).
   - When the list has a row for the source address, the proxy uses the rule of today (`callertable.Lookup`): the
     name and the key of the certificate must agree with the row, and the groups are row ∩ certificate. A row with
     only the addresses gives `unknown`.
   - When the list has no row for the source address, the identity comes from the certificate (item 2).
2. **The identity from the certificate.** The proxy gives an identity only when all of these are true:
   - the certificate has `mg:member`, no other `mg:` group except `mg:epoch-<n>` (item 5), and thus no kind that is
     not a caller (a future kind is `unknown`);
   - the name is exactly `<label>.<login>.<zone>` with exactly one `u:<login>`, or `<label>.<zone>` without `u:`,
     with the zone of the configuration;
   - the source address is an address of the certificate, not an address of its unsafe networks (a source behind a
     gateway or a bridge stays `unknown`). The proxy gets the networks of the certificate for this check;
   - a group rule, a host rule or a rule to `any` of the service admits the certificate (the configuration has these
     rules; a source that only a rule with a CIDR admits stays `unknown`, as today; question 650);
   - for the audience `own` without the option, the login is the login of the configuration ("only this login").
   The groups are the groups of the certificate ∩ the groups of the audience of the service (in the configuration).
   A server node and an unmanaged device are never on this path: they always have a row (item 3).
3. **The rows** are a function of the replicated state only. Two server nodes make the same list, and the
   configuration agreement covers it.
   - **The reduction.** The state machine compares, at one place, the stored signed entitlement of each subject with
     its current entitlement (`statemodel.Entitlement`): when a signature of a voter is overwritten or deleted, and at
     each change of the subject. A reduction is each difference except added groups: a removed group, another name,
     another login, another key, other networks, and the removal, the revocation, the suspension, the lapse or the
     restriction of the device. A test lists each command type and checks that each reduction is recorded.
   - **The end.** Each reduction gets an end in the state when it is recorded: the largest `valid_until_ms` of the
     signatures on the old entitlement, plus the largest lifetime that this entitlement permits, plus
     `ClockTolerance` and the time tolerance of the state machine. A later change of a setting does not make it
     shorter. With the defaults this is approximately 3 days; with `max_replica_staleness` off, approximately 31
     days; for a server node or an unmanaged client, up to 60 or 120 days. The state machine removes a reduction when
     the time of the state passes its end, not the clock of a node.
   - **The rows of a service.** A row for each subject with a reduction that is not ended, for each server node and
     for each unmanaged device (also the ones that left the audience, until their end). A reduction of a group is in
     the list of a service only when the group is a group of its audience; each other reduction is in each list. The
     row is exactly the row that the table of today has for the subject; when the table of today has no row for it
     (not admitted, not operational, restricted, removed, no key, another login for the audience `own`), the row has
     only the addresses and gives `unknown`. The builder never skips a subject with a reduction. One row for each
     address: a reused address gets the row of its current holder, else `unknown`.
4. **The key.** On the path of item 2, the proxy does not compare the key with a recorded key. A holder of the key
   of a CA of a node (A6 with the key of the signer; a thief of a backup) can make a certificate for each login and
   each audience group. The firewall of each host has the same trust in that certificate today. An admin can mark a
   service `identity: strict`: then the host gets the table of today for all callers (with the key and the limit),
   and the review refuses a change that gives a strict service more callers than the limit. The owner accepted this
   (question 647).
5. **A mass change: the identity epoch** (question 649). When the rows of a service are more than the limit (for
   example after SCIM removed a group from 10,000 users), the server nodes do not cut the list:
   - The state machine gives the network a new identity epoch N and records it for each device that keeps the group
     G, and for each device that gets G while the entry is active. The certificate of such a device has the system
     group `mg:epoch-<N>`. Its `cert_groups` changes, so its agent renews, with a random delay of up to 10 minutes.
   - The configuration has one group entry "G: only from a row, or from a certificate with an epoch of N or more",
     in place of the rows of the reductions of G. An old entitlement has a lower epoch: a node with an old replica
     can not give G back. No time is compared.
   - The entry ends with the last reduction of G that it replaces. The server nodes select the groups of the entries
     in a fixed order (the most rows first, then the name).
   - When the list is still over the limit, the host gets no identity (`waits: limit`), as today, with the alert.
6. **No list never means no rows.** The configuration has the mode. A host without the mode `certificate` uses the
   table as today. An empty list in the mode `certificate` means "no row".
7. **The migration.** A new feature of the gate and a new capability of the host (`device/service-identity-cert`,
   also for the Kubernetes proxy and the library). A host with the capability gets the mode `certificate`; each other
   host gets the table of today, with the limit. The state of each service shows the mode. The table code stays until
   the oldest supported host has the capability. The wire format to the backend, `pkg/serviceid` and the signed
   identity of ADR-0101 do not change.
8. **Open connections.** After a new configuration, the proxy compares the identity of each open connection again
   and closes each connection whose identity changed (as ADR-0095 item 3).
9. **The signals of the limit** (the metric, the alert, the webhook event `alert.identity_limit`, the warning of the
   review) stay, for the table mode, `identity: strict` and a list over the limit.
10. ADR-0095 item 3 changes: "the identity comes from a table in the generation of the host" becomes "the identity
    comes from the certificate of the tunnel, limited by the audience and the rules of the service and by the rows of
    the callers whose entitlement became smaller". When this ADR is accepted, ADR-0095 gets the status "Superseded
    in item 3 by ADR-0104".

## Consequences

- The size of the configuration of a host depends on the reductions before their end, the server nodes and the
  unmanaged devices, not on the number of callers. Estimates (not measured) for 20,000 devices and approximately 50
  reductions a day: 30 to 150 rows with the defaults, 300 to 1,600 with `max_replica_staleness` off. A full row has
  approximately 150 to 180 bytes, a row with only the addresses approximately 40 bytes.
- The resilience stays: the proxy needs no server node at a connection. A host with an old configuration gives a
  new device or a new group its identity without a new configuration.
- A3 and A6 (without a CA key) get the same result as today: a certificate from an old entitlement (a removed group,
  an old key, a revoked device) meets the row of the subject until the old entitlement and its certificates can not
  exist any more. A false server node can not leave out a row: the configuration agreement compares the list.
- The key pinning of R-02 stays only for the rows and for `identity: strict` (item 4). Plan 39 records the change for
  A6 with the key of a signer.
- A mass change costs one system group for each certificate of the devices that keep the group, new signatures of
  the voters for their entitlements (estimate: approximately 19 MB in the Raft log for 20,000 devices and 3 voters,
  once), and approximately 33 renewals a second for 10 minutes for 20,000 devices.
- The lookup on the proxy becomes a map by address, not a linear scan of the table.

Tasks for the plan of the implementation:

- The test oracle: the builder of the table of today stays in the tests. For each certificate that is not expired,
  the identity of the new model must be a subset of the identity of the old model. The certificates include the ones
  that a node with an old replica issues after each change: a removed group, a rotated key, a revoked device, a
  reused address.
- The consumers of `statemodel.Groups` accept `mg:epoch-<n>`: the issue log comparison (`internal/fsm/issued.go`),
  `unmanagedBlocked`, the compiler of the policy.
- The time tolerance of the voters: a voter that did not apply the change yet can sign the old content; the end of a
  reduction includes the time tolerance of the state machine (10 minutes).
- The documentation: `doc/admin/service-identity.md` (the two paths, the rows, the mode, `identity: strict`, the
  epoch), the runbook of the limit, and the page of the format for the backends (no change of the format).

## Implementation notes

Plan 77 implements this decision. Its review (2027-01-01, questions 660 and 670) makes these rules stricter than the
text above; the decision does not change:

- The end of a reduction is also at least the time of the state + the time tolerance + `SignedValidity` of the subject
  (for signatures that only the Raft log has), not only the stored signatures + the lifetime.
- The entitlements of a token and of a lease are subjects of the reductions too (question 660): a queued device stays
  `unknown` until it commits, and then gets a row with its key.
- The host numbers of the leases that no device holds get no identity from a certificate (a list of ranges in the
  configuration).
- The warm-up after the gate is at least the longest end that a lost signature can have; the short bound (approximately
  3 days) only when the state shows that no setting became shorter in the last 30 days (question 670).

A limit of the consequence "A3 and A6 (without a CA key) get the same result as today" (2027-01-02, S-692): the end of a
reduction assumes that no voter signs the old entitlement later than the time tolerance after the change. A voter signs
only when its replica has an own entry of the last 5 minutes, so a voter that was off does not sign an old content. A
false leader can still keep a voter behind: it sends no new entries and gives a false answer for the entry of the
voter. It gets the signatures of this voter directly and does not put them into the log, so the state machine can not
record a later end. With its own vote, the signatures of enough voters that are behind (one of three), and a device
that had the right, it gets a certificate with the old right also after the end of the row. This is possible only
while the false node is the leader. `identity: strict` keeps the table for a service with a high damage.

## Related ideas

- IDEA-0057 (an SDK for the identity): easier; the host needs less data for the identity.
- IDEA-0077 (block the old certificate at each removal of a group): less necessary; the rows already remove the group
  from the identity, not from the firewall. Not part of this ADR (question 648).
- IDEA-0083 (a Go package for an instance of a workload class): no effect; it uses the same identity.
