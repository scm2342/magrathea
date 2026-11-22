# ADR-0027: Security hardening of the concept

- Status: Proposed
- Date: 2026-11-22

## Context

A security review of the concept (2026-11-22) found gaps. The gaps do not need a change of the core concepts or
of the requirements. Each item below closes one gap. The plans contain the details.

## Decision

1. **Compromised node.** Each change set in the Raft log has the signatures of its author and its approvers. Each
   node verifies them in `FSM.Apply`. Commands from nodes (IP leases, issue logs, token counters) have a node
   signature and are limited to these types. Each node records and replicates the certificates that it issues.
   Other nodes compare them with the state and alert on a difference. (02, 05)
2. **Cluster manifest.** The CA bundle, the node list, the node keys, the pins and the endpoints are one signed
   manifest with a version that only increases. Agents refuse an older version. The network fingerprint from the
   join descriptor is the trust anchor. Without the offline root, each new manifest needs the signatures of a
   majority of the voters in the previous manifest. (02, 03)
3. **Revocation of devices.** Revocation applies to all certificates of a device, also the bootstrap certificate
   and certificates from other nodes. `pki.disconnect_invalid` is an invariant. (02, 08)
4. **Limits for `mg:bootstrap`.** The server authorizes each API request also by the groups of the peer. A peer
   with only `mg:bootstrap` can use only enrollment status, renewal, configuration download and OIDC login.
   (02, 08)
5. **Signed requests.** A device has a Nebula key (X25519) and a separate signing key (Ed25519, or P-256 ECDSA
   in a keystore without Ed25519). Signed requests contain a
   timestamp, a nonce and the target node. Servers refuse replays. (02)
6. **Rate limits from Phase 1** on enrollment, login, TOTP and fallback renewal. (02, 05)
7. **Enrollment.** Access requests without a credential get no IP and no certificate before approval. All join
   channels have signed descriptors. Approvers compare a verification code. Device-grant logins need a
   confirmation on another device of the user, if one exists. The server binds the OIDC `state` to the device.
   (03, 13)
8. **Staleness.** `max_replica_staleness` starts at the last applied log entry, not at the last contact. After
   this time, the node stops all device renewals, because it cannot know the revocations. (08)
9. **DNS.** User devices get names only below `<user>.<zone>`. Admin records have priority. Each client gets a
   zone view with only the hosts that it can reach. (10)
10. **Routing.** `exit:` rules do not include the local, private, link-local and metadata networks of the exit
    node. Gateways have minimal groups by default. (10)
11. **Change review.** An approval is a signature over the operations, the base revision and the effects. A
    rebase that changes the effects makes the approvals invalid. New risk classes for tokens, DNS servers, OTLP
    endpoints, OIDC rules and gateways. (11)
12. **MCP OAuth.** PKCE, exact redirect URIs, audience-bound short tokens, dynamic client registration off by
    default. (11)
13. **Local frontends.** The GUI secret is single-use and expires after 60 seconds. The agent socket is limited
    to a group, and the agent binds signatures to the local operating-system user. `magrathea monitor` supplies
    only telemetry and requires a local token. (12, 13)
14. **Secrets in the replicated state.** TOTP seeds are secrets. Each node and each backup has them. Encrypt
    backups. Each node needs the highest protection level. (07, 13)
15. **Recovery.** `recover --from-local` needs root on the node, and the offline root if it exists. The new
    cluster publishes a new manifest. Local revocation queues of all nodes go into the new cluster. (08)

## Consequences

- More work in Phase 1: signatures in the FSM, the manifest, rate limits and replay protection.
- Some ease-of-use cost: verification codes and the confirmation of device-grant logins. The admin can turn off
  the confirmation for each OIDC rule (ADR-0002).
- A compromised node stays a severe event. These measures make it detectable and limit false admin changes. They
  do not limit the certificates that a node CA can sign.
- The new open questions are in `plans/06-open-questions.md` (questions 37 and later).
