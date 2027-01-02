# Runbooks

Each runbook is for one incident: the signs, the steps, and the check at the end. The commands need a login with
the role owner or admin (`magrathea login`), unless the runbook says otherwise. A high or critical change needs a
step-up. With two or more owners or admins, it also needs the approval of a second one (refer to
[Change sets](changes.md#risk-classes-and-approvals)). Each alert of `contrib/monitoring/prometheus/alerts.yml` has
the annotation `runbook_url` with its runbook (refer to [the alerts](#the-alerts)).

Write down what you do and when. The audit log has the changes: `magrathea admin audit list -since 24h`.

## Pages

- [Server nodes](runbooks-server-nodes.md): a compromised server node, the quorum, the disk, the state machine,
  the key files.
- [Certificates and login](runbooks-certificates.md): the offline root key, the CA, the renewals, the signer, the
  edge, the IdP.
- [Devices and users](runbooks-devices.md): a lost or compromised device, a lost passkey, restricted devices, a
  gatekeeper, a workload class.
- [Backups, configuration and services](runbooks-backups-and-services.md): the backups, the restore, the approval
  requirements, managed scopes, WireGuard bridges, services.

## The alerts

| Alert | Section |
|-------|---------|
| `MagratheaNoQuorum` | [The loss of the quorum](runbooks-server-nodes.md#the-loss-of-the-quorum) |
| `MagratheaNodeDown` | [A full disk](runbooks-server-nodes.md#a-full-disk), [The loss of the quorum](runbooks-server-nodes.md#the-loss-of-the-quorum) |
| `MagratheaStateDiskLow` | [A full disk](runbooks-server-nodes.md#a-full-disk) |
| `MagratheaCheckpointFailed`, `MagratheaSnapshotRefused` | [A checkpoint fails or a snapshot is refused](runbooks-server-nodes.md#a-checkpoint-fails-or-a-snapshot-is-refused) |
| `MagratheaNodeCertNotRenewed` | [The signer of a node does not run](runbooks-certificates.md#the-signer-of-a-node-does-not-run) |
| `MagratheaApiOverload` | [The API refuses many requests](runbooks-server-nodes.md#the-api-refuses-many-requests) |
| `MagratheaFSMStopped` | [The state machine stopped](runbooks-server-nodes.md#the-state-machine-stopped) |
| `MagratheaReplicaStale` | [The renewals fail](runbooks-certificates.md#the-renewals-fail) |
| `MagratheaCAExpiresSoon`, `MagratheaCARotationWaiting`, `MagratheaCAExpiresVerySoon` | [The expiry of a CA](runbooks-certificates.md#the-expiry-of-a-ca) |
| `MagratheaDeviceFeatureDeadline` | the devices that need an update: `magrathea admin feature list` (refer to [Device features](server-nodes.md#device-features)) |
| `MagratheaAuditExportFailing` | the export to the target in the label `sink` fails: the node log has "audit export" with the error. Check the target, its address and its TLS certificate (`?ca=`). The node keeps the events and sends them when the target is back ([Export of the audit log](monitoring.md#export-of-the-audit-log)) |
| `MagratheaFleetValidityLow`, `MagratheaRenewalFailures` | [The renewals fail](runbooks-certificates.md#the-renewals-fail) |
| `MagratheaIPLeaseLow` | the IP pool lease of a node has fewer than 8 addresses for joins without quorum: the overlay network is nearly full (revoke unused devices), or the node used its lease (restore the quorum; the node then fills its lease again). Refer to [Join tokens](devices.md#join-tokens) |
| `MagratheaOldProposal` | a change set waits for an approval: `magrathea change list` (refer to [Change sets](changes.md)) |
| `MagratheaIssueAnomaly`, `MagratheaIssueLogSilent` | [A compromised server node](runbooks-server-nodes.md#a-compromised-server-node), [Certificate checks](node-keys.md#certificate-checks) |
| `MagratheaLocalRevocationOpen` | a revocation without quorum waits: revoke the device in the cluster too ([Without quorum](server-nodes.md#without-quorum)) |
| `MagratheaRolloutHalted` | the staged rollout of a policy stopped: `magrathea admin rollout status`, then `rollout continue` or a fix (refer to [Policy](policy.md)) |
| `MagratheaLimitLonger`, the webhook event `alert.limit_longer` | [A limit got longer through the IdP](runbooks-certificates.md#a-limit-got-longer-through-the-idp) |
| `MagratheaIdpAuthTime`, the webhook event `alert.idp_auth_time` | [The IdP does not ask for the login again](runbooks-certificates.md#the-idp-does-not-ask-for-the-login-again) |
| `MagratheaSecurityAlert` | the label `kind` selects the row below; the node log has the details (`magrathea monitor logs -level warn`) |
| `MagratheaSecurityAlert` `login_failures`, `enroll_failures` | each 20 failed logins or joins of one user or source: the audit events `alert.login_failures` and `alert.enroll_failures` name the source ([A compromised device](runbooks-devices.md#a-compromised-device)) |
| `MagratheaSecurityAlert` `idp_unreachable`, `idp_faulty`, `idp_mass_refusal` | [The IdP does not answer](runbooks-certificates.md#the-idp-does-not-answer) |
| `MagratheaSecurityAlert` `identity_rules` | [Identity rules](users.md#identity-rules) |
| `MagratheaSecurityAlert` `scim_mass` | [SCIM](users.md#scim): `magrathea admin idp scim-held <idp>` |
| `MagratheaSecurityAlert` `break_glass` | [Break-glass and device approvals](governance-documents.md#break-glass-and-device-approvals) |
| `MagratheaSecurityAlert` `local_revocation_rejected`, `queued_enrollment_rejected` | [Without quorum](server-nodes.md#without-quorum) |
| `MagratheaSecurityAlert` `k8s_unknown_key`, `k8s_unpinned_key` | [The signing keys of the cluster](kubernetes.md#the-signing-keys-of-the-cluster) |
| `MagratheaSecurityAlert` `edge_publish` | [The edge does not answer](runbooks-certificates.md#the-edge-does-not-answer) |
| `MagratheaBackupTooOld`, the webhook events `backup.failed`, `alert.backup_stale` | [A backup is too old](runbooks-backups-and-services.md#a-backup-is-too-old) |
| `MagratheaBackupTargetPending`, the webhook event `backup.target_pending` | [An unknown backup target waits](runbooks-backups-and-services.md#an-unknown-backup-target-waits) |
| `MagratheaBackupMissing`, the webhook event `alert.backup_missing` | [A backup is missing on the target](runbooks-backups-and-services.md#a-backup-is-missing-on-the-target) |
| `MagratheaApprovalsLowering`, the webhook event `approvals.lowering_pending` | [A lowering of the approval requirements waits](runbooks-backups-and-services.md#a-lowering-of-the-approval-requirements-waits) |
| `MagratheaWireGuardBridgeDown` | [A WireGuard bridge does not run](runbooks-backups-and-services.md#a-wireguard-bridge-does-not-run) |
| `MagratheaServiceProxyDown` | [The proxy of a service does not run](runbooks-backups-and-services.md#the-proxy-of-a-service-does-not-run) |
| `MagratheaWorkloadClassFull`, `MagratheaWorkloadTokenUsedUp` | [A workload class is full or its token is used up](runbooks-devices.md#a-workload-class-is-full-or-its-token-is-used-up) |
| `MagratheaIdentityCallerLimit`, `MagratheaIdentityCallersNearLimit`, the webhook event `alert.identity_limit` | [The identity of the caller waits for the limit](runbooks-backups-and-services.md#the-identity-of-the-caller-waits-for-the-limit) |
| the webhook events `alert.log_diverged`, `alert.signer_refused`, `alert.config_rollback` | [A log that differs, a signer that refuses, a rollback](runbooks-server-nodes.md#a-log-that-differs-a-signer-that-refuses-a-rollback) |
| the webhook event `scim.held` | [SCIM](users.md#scim) |
| the webhook event `role.lapsed` | [The attestation of a role](governance-documents.md#the-attestation-of-a-role), [The access review](governance-documents.md#the-access-review) |
| the webhook event `consent.restricted` | [Devices restricted by the documents](runbooks-devices.md#devices-restricted-by-the-documents) |
| `MagratheaGatekeeperBraked`, the webhook events `alert.gatekeeper_brake`, `alert.gatekeeper_exemption_repeated` | [A gatekeeper restricts too many devices](runbooks-devices.md#a-gatekeeper-restricts-too-many-devices) |
| the webhook events `alert.gatekeeper_expiring`, `alert.gatekeeper_ended` | a new expiry (`magrathea admin gatekeeper set -expires 90d <name>`) or a new gatekeeper ([The revocation and the expiry](gatekeepers.md#the-revocation-and-the-expiry)) |
| the webhook event `alert.gatekeeper_paused` | `magrathea admin gatekeeper resume <name>` when the other system is correct ([The pause](gatekeepers.md#the-pause)) |
| the webhook event `alert.reports_missing` | [Missing reports](reports.md#missing-reports) |
| the webhook events `alert.old_voter`, `alert.unlogged_certificate` | [An old voter](runbooks-server-nodes.md#an-old-voter), [A compromised server node](runbooks-server-nodes.md#a-compromised-server-node) |
