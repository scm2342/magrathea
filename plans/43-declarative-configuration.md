# 43 – Declarative configuration: the network document, `config plan`, `config propose`, the proposer, managed scopes

The owner decided the goal and the frame of this design on 2026-12-04 (questions 317 to 319, IDEA-0034):

- all four parts in one design: the network document with a round trip, `magrathea config plan` and `magrathea config
  propose`, the rules for deletions and the drift report, and the managed scopes (question 317);
- a new service identity that can only propose change sets: the proposer (question 318); CI jobs and the OpenTofu
  provider (plan 45) use it; the approval stays with humans in a Magrathea frontend;
- question 70 stays: an approval binds to the base revision, and the tools propose again after a rebase (question
  319).

ADR-0073 (Proposed) records the decision. Release 0.40 (questions 383 and 365; the owner started it on 2026-12-08).
Plan 45 (the OpenTofu provider) uses the API of §4.

The principle (IDEA-0034): **the file describes, the humans approve.** A file in a git repository, a CI runner or a
server node never gives the permission to apply a change. Each change stays a change set (plan 11) with the approvals
of its risk class (plan 19).

## 1. Goals

- An admin keeps the network configuration in git: a review in pull requests, a history, a reproducible state.
- `magrathea config export` gives the configuration as one text document; `config plan` on the same document shows
  no change (the round trip).
- `config plan` shows what a document changes, with the effects and the risk class that the state machine calculates,
  before anything changes.
- A CI job proposes a change set with a credential that can only propose. A stolen credential gives no approval, no
  secret and no other API call.
- An admin can make an object type "managed": then the server nodes refuse each change there that does not come from
  a document, except with break-glass (ADR-0035). The client does not enforce it (ADR-0014).
- No new trust path for the approval: the risk classes, the step-up, four-eyes and the effects review stay as they
  are (plan 19, ADR-0027).

## 2. The layers and the content of the document

### 2.1 The three layers (IDEA-0034)

| Layer | Examples | In this design |
|-------|----------|----------------|
| Host configuration | ports, `dataDir`, the edge, `joinFile`, `keyProtection` | No. It is declarative already (the NixOS module, `magrathea install`). The declarative join of a server node stays in IDEA-0034. |
| Network configuration | policy, groups, DNS records, routes, exit nodes, client settings, IdPs, identity rules | Yes: the network document. |
| Identities and events | users, devices, tokens, enrollments, approvals, revocations, credentials | No. These are events; many have no inverse (plan 11). |

### 2.2 The object types of the document (version 1)

Each top-level key of the document is one **object type**. The object type is also the unit of the deletion rule
(§5) and of the managed scopes (§7). The document refers to objects by name, never by ID.

| Key | Content | Operations (`proto/magrathea/raft/v1`) | Identity of an object |
|-----|---------|----------------------------------------|-----------------------|
| `policy` | the policy text (plan 17) | `SetPolicy` | – (one text) |
| `groups` | the groups, their description, the IdP mapping of an IdP-managed group | `CreateGroup`, `SetGroupDescription` (new), `DeleteGroup`, `SetGroupIdp` | the name |
| `memberships` | the users of each group (logins) | `SetGroupMembers` (the device members stay as they are) | the group name |
| `profiles` | the profiles with their groups, flags, lifetimes, the approval mode and the idle limits | `PutProfile`, `SetIdleLimit` (profile layer) | the name |
| `dns` | the admin records of the overlay zone | `PutDNSRecord`, `DeleteDNSRecord` | name, type and value |
| `routes` | the routes to site networks with their gateways (device or node names) | `PutRoute`, `DeleteRoute` | the name |
| `exits` | the exit nodes and the offers of the profiles and groups | `PutExitNode`, `DeleteExitNode`, `SetExitOffer` | the name; an offer: profile or group |
| `settings` | the client settings of the layers network, profile and group | `SetSetting` | layer, target and key |
| `nodes` | the participant settings of the existing server nodes | `SetNodeGroups`, `SetNodeStrictOutbound`, `SetNodeRelay` | the node name |
| `idps` | the OIDC identity providers, their clients and liveness settings; secrets by reference (§3.4) | `PutIdp`, `RemoveIdp` | the name |
| `identityRules` | the identity rules in CEL (plan 32 §7.4) | `SetIdentityRules` | – (one text) |
| `k8sClusters` | the Kubernetes cluster objects (plans 56, 59): the issuer, the keys, the profile, the namespace entries (the groups, the short names, the kind, the zone names, the wildcards, and from release 0.54 `identity`, plan 66 §4: the gate `k8s/identity`, `keep`) and the other options | `PutK8sCluster`, `RemoveK8sCluster` | the name |
| `options` | the network options: OTLP export, audit retention, debug sessions, presence, path reports, access requests, the gate of unmanaged clients, the idle defaults, auto-restricted, server nodes as gateways | `SetTelemetryExport`, `SetAuditRetention`, `SetDebugAllowed`, `SetPresence`, `SetPathReports`, `SetRequestAccess`, `SetUnmanagedClients`, `SetNetworkIdle`, `SetDeviceLifecycle`, `SetNodeRouting` | the option name |

Technical defaults (decided by the agent, 2026-12-04):

- **Memberships are a separate object type**, so that an admin can manage `groups` with a file and keep the members
  in a frontend. The document has only users: the device members come from the profiles, the approvals and the
  enrollments (events), and change too often for a file. An IdP-managed group has no `memberships` entry: the IdP
  gives its members (plan 32 §7.5).
- **Settings of the device layer** and the idle limits of a user or a device stay out: they belong to an identity.
- **`SetGroupDescription`** (new, low): today a group description can not change (`CreateGroup` only). Without it,
  a changed description in a document can not apply.
- **Profiles have no deletion operation.** A profile that is not in the document stays; `config plan` warns.

### 2.3 What the document does not contain

| Group | Operations | Reason |
|-------|------------|--------|
| Identities | `CreateUser`, `SetUserRoles`, `SetUserState`, `RemoveUser`, `SetUserIdp`, `ApproveDevice`, `SetDeviceGroups`, `SetDeviceState`, `RenameDevice`, `AddUnmanagedDevice`, `AuthorizeUnmanagedCertificate`, `ConfirmDevice`, `ConfirmOidcDevice`, `SetIdleLimit` (user, device) | events of identities (IDEA-0034); users come from a frontend or SCIM |
| Tokens and credentials | `CreateToken`, `RevokeToken`, `SetScimToken`, the proposers (§6) | credentials; a file must not make them |
| Decisions | `DecideRuleMembership`, `DecideAccessRequest`, `DecideScimHold`, `HoldDeviceFeature`, `EnableDeviceFeature`, `SetDebugSession`, `RolloutNow`, `ContinueRollout` | an act of a human at a time, not a state |
| The cluster and the manifest | `AddNode`, `SetNodeRole`, `RemoveNode`, `SetNodeCredentials`, `SetNodeEndpoints`, `SetVoterSettings`, `SetReplicaStaleness`, `SetConfigAgreement`, `SetRoot`, `ApproveCARotation`, `RequestNodeKeys`, `ApproveNodeKeys`, `SetEntitlements`, `SetCredentialNodes`, `SetDeviceFeatureSettings` | many need the offline root or the voters (ADR-0044, ADR-0052); host layer |
| The rules of the approval | `SetAuthMethods`, `SetStepUpCritical`, `SetStepUpEachChange`, `SetOidcRoleDevice`, `SetManagedScopes` (new) | §2.4 |
| Owner functions with secrets | `SetWebhook`, `SetBackupRecipients`, `SetEdgeAttachment` | only an owner sets them (plan 41 §2.3); the edge needs the agreement of its operator (ADR-0054) |

### 2.4 The document never changes the rules of its own approval

The rules that protect the approval (the authentication methods, the step-up policy, the roles, the proposers and the
managed scopes) are not object types of the document. A file that the approval reviews must not change the rules of
that approval. An admin changes them in a frontend, as before. A later document version can add an object type only
with this rule (a decision of ADR-0073).

## 3. The network document

### 3.1 The form

The network document is YAML (`go.yaml.in/yaml/v3`, already a dependency). It has the field `version:` (1), the field
`network:` (the network name: `config plan` refuses a document of another network), and one top-level key for each
object type that it controls. An example:

```yaml
version: 1
network: home
policy: |
  allow group:admins -> any : tcp/22
  allow group:developers -> group:servers : tcp/443
groups:
  admins: {}
  developers:
    description: the developers
  servers: {}
memberships:
  admins: [alice]
  developers: [alice, bob]
dns:
  records:
    - {name: gitlab, type: A, value: 10.42.0.5, ttl: 300}
idps:
  corp:
    issuer: https://id.example.com
    clients:
      browser: {id: magrathea-cli, auth: none}
      web: {id: magrathea-web, auth: secret, secret: {ref: idp/corp/web}}
options:
  auditRetention: 365d
  presence: true
```

The exact field names of each object type follow the flags of the commands of `magrathea admin` (camel case). Step a
writes the schema into this plan.

### 3.2 The canonical form and the round trip

- `config export` writes the **canonical form**: the object types in the order of the table of §2.2, the keys of an
  object in the order of the schema, the named objects sorted by name, the lists of a set sorted, durations with the
  largest exact unit (`d`, `h`, `m`, `s`), the texts (`policy`, `identityRules`) as block scalars with the stored text
  unchanged, LF line ends, no comments.
- The parser accepts comments and each order of the keys. It refuses: an unknown key, a duplicate key, anchors,
  aliases, tags and merge keys, a document that is not UTF-8, and a `version:` that it does not know.
- The **document hash** is the SHA-256 of the canonical form of the parsed document (so the comments of a file do not
  change it). `config plan` prints it; the review shows it.
- **The round trip**: for each state, `parse(export(state))` exports the same bytes, and `config plan` on the export
  has no operation. A Go test checks this for the states of the test fixtures and of the fuzz target (§11).
- The package `internal/netdoc` has the schema, the parser, the canonical writer and the export from the state (a
  read-only query on the state database). The server and the state machine use the same export (§8.3). It imports
  only the standard library, protobuf, the code in `gen/` and the YAML library, so that the OpenTofu provider (a
  second Go module below the path of this module, plan 45) can use the same types.

### 3.3 References to identities

The document names users (logins), devices and server nodes (names), but it never makes them. `config plan` refuses a
name that does not exist (for example "memberships.developers: no user carol"). A removed user (plan 13) is not a
member, so a document with its login gives this error after the removal: the admin edits the file.

### 3.4 Secrets by reference

- **A secret is never in the document**, never in an answer of `ConfigService`, and never in a change set of a
  proposer.
- In version 1, the secrets of the object types are the client secrets of the IdPs (sealed to the credential key,
  plan 32). The document has `secret: {ref: idp/<IdP name>/<client kind>}`. The name of a reference is fixed by its
  place: there is no store of named secrets in the state.
- A reference means "keep the current sealed value". The operation `PutIdp` gets the field `IdpClient.keep_sealed`
  (new): the state machine copies the current sealed value. Thus the ciphertext also does not leave the nodes.
- A reference to a secret that does not exist yet (a new client, or a change from `none` to `secret`) is an error of
  `config plan`, with the command that sets it: a human runs `magrathea config propose -secret
  idp/corp/web=<file> <document>`. The CLI reads the file and seals the value on the machine of the admin, as `admin
  idp put -web-secret-file` does today. A new value of a secret is never a field of the document.
- The state machine refuses a change set of a proposer that sets a sealed value (not `keep_sealed`). Thus only a human
  with a session gives a secret to the network.
- `config export` writes the reference for each client with a secret.

### 3.5 Limits

A document has at most 512 KiB, the change set of a document at most 1000 operations (the limit of each change set),
and the texts the limits of their operations (technical defaults, decided by the agent, 2026-12-04).

### 3.6 The schema of version 1 (step a)

`internal/netdoc/schema.go` has the schema; the field names are the fields of the operations in camel case. An object is
named, never an ID. A duration is a text with one unit (`d`, `h`, `m`, `s`, `ms`; `-1ms` where the operation means
"off" or "unlimited"); a number without a unit is refused.

| Type | Fields (the operation) |
|------|------------------------|
| `policy` | a text (`SetPolicy`) |
| `groups` | name → `description`, `idp`, `idpValue`, `idpApprove` (`CreateGroup`, `SetGroupDescription`, `SetGroupIdp`) |
| `memberships` | group name → the logins (`SetGroupMembers`; the devices stay) |
| `profiles` | name → `approvalMode`, `groups`, `flags`, `outageBudget`, `bootstrapLifetime`, `keyRotation`, `maxReplicaStaleness`, `strictOutbound`, `enrollWithoutQuorum`, `debugPermitted` (`PutProfile`); `idle`, `confirm` (`SetIdleLimit`; absent: the limit of the network, `0s`: off) |
| `dns` | `records`: a list of `name`, `type`, `value`, `ttl` (seconds, required) (`PutDNSRecord`, `DeleteDNSRecord`) |
| `routes` | name → `cidrs`, `gateways` (a list of `device` or `node`, and `weight`), `routed`, `siteConnections` (`PutRoute`, `DeleteRoute`) |
| `exits` | `nodes`: name → `device` or `node` (`PutExitNode`, `DeleteExitNode`); `offers`: a list of `profile` or `group`, `mode`, `exitNodes`, `killSwitch`, `blockLocalNetwork`, `priority` (`SetExitOffer`) |
| `settings` | `network`: key → `value` (JSON), `rule`; `profiles` and `groups`: name → key → `value`, `rule`, `priority` (`SetSetting`) |
| `nodes` | name → `groups`, `strictOutbound`, `relay` (`SetNodeGroups`, `SetNodeStrictOutbound`, `SetNodeRelay`) |
| `idps` | name → `issuer`, `keyClaim`, `loginClaim`, `coupling`, `insecureHttp`, `clients` (kind → `id`, `auth`, `secret: {ref: idp/<name>/<kind>}`), `settings` (`refreshInterval`, `browserMaxAge`, `authMaxAge`, `unreachableGrace`, `unreachableResume`, `massRefusalPercent`, `massRefusalMin`, `logoutEffect`, `maxIdpGroups`, `scimMassPercent`, `scimMassMin`, `scimMassWindow`) (`PutIdp`) |
| `identityRules` | a text (`SetIdentityRules`) |
| `options` | `otlpEndpoint`, `auditRetention`, `debugAllowed`, `presence`, `pathReports` (`enabled`, `history`), `requestAccess`, `unmanagedMaxLifetime`, `idle` (`user`, `service`, `confirmUser`, `confirmService`), `lifecycle` (`restricted`, `pendingExpiry`, `restrictedForUsers`), `nodeRouting` (the operations of §2.2) |

Each option of `options` is a named object without a deletion, as a profile: an option that is not in the document
stays as it is (several options have a default that is not the zero value, for example `presence` on). The groups of
an option (`pathReports`, `idle`, `lifecycle`) have all their fields, as their operation sets all of them. The export
writes each option. The canonical order of the named objects: by name; of the DNS records: by name, type and value; of the offers: the
group offers, then the profile offers, by name; the lists of a set (groups, flags, CIDRs, logins, exit nodes): sorted.

## 4. The commands and the API

### 4.1 The CLI

| Command | Who | What |
|---------|-----|------|
| `magrathea config export [-types <type,…>] [-out <file>]` | a user with a read role (`owner`, `admin`, `approver`, `viewer`), or a proposer (only its object types) | the canonical document of the current revision |
| `magrathea config plan [-proposer-token <file>] [-detailed-exitcode] <file>` | the same | the difference, the operations, the effects, the risk class, the deletions, the drift, the managed scopes; changes nothing |
| `magrathea config propose [-proposer-token <file>] [-commit <ID>] [-replace] [-wait <duration>] [-approve] [-secret <ref>=<file>] <file>` | an `owner` or `admin` with a session, or a proposer | plan, then a signed change set as a proposal |
| `magrathea config status` | a read role | the managed scopes, the last document of each object type (revision, hash, origin), the drift |
| `magrathea config manage <type>… [-only <proposer>…]` and `config unmanage <type>…` | an `owner` or `admin` | the managed scopes (§7; critical) |
| `magrathea admin proposer create -name <name> -types <type,…> [-valid 2160h] [-out <file>]` | an `owner` or `admin` | a proposer and its token (§6; critical); the token is shown one time |
| `magrathea admin proposer list` and `admin proposer revoke <name>` | a read role; an `owner` or `admin` | the proposers; revoke (low) |

- Without `-proposer-token`, the commands use the agent socket and the session of the user, as each admin command. The
  environment variable `MAGRATHEA_PROPOSER_TOKEN_FILE` is the default of `-proposer-token` (for CI jobs).
- `-detailed-exitcode`: the exit code 0 without a change, 2 with changes, 1 for an error (as `tofu plan`).
- `-commit`: the git commit for the origin. Without it, the CLI reads `git rev-parse HEAD` in the directory of the
  file, and adds `+dirty` when the file has changes that are not committed. The origin is `config: <commit>` (at most
  120 characters, the rule of `ChangeSet.origin`). The origin is not verified (plan 22): the review says so.
- `-replace`: the proposal withdraws the older open proposals of the same author first (a CI job that proposes each
  new commit).
- `-wait`: wait until the change set is applied, rejected, expired or in conflict, at most for the duration. The exit
  code: 0 applied, 3 rejected or expired, 4 conflict (propose again), 5 the time ended.
- `-approve` (only a human): the author approves in the same call, with the step-up for this change set (F31; the CLI
  asks for the password and the TOTP code). Then a low or medium change set applies at once.
- `-secret` (only a human): §3.4.

### 4.2 The Connect service `ConfigService`

A new service in `proto/magrathea/api/v1/config.proto`:

```proto
service ConfigService {
  rpc Export(ExportRequest) returns (ExportResponse);           // the canonical document of the current revision
  rpc Plan(PlanRequest) returns (PlanResponse);                 // the difference and the review; no change
  rpc Propose(ProposeRequest) returns (ProposeResponse);        // a signed change set of a document
  rpc GetProposal(GetProposalRequest) returns (GetProposalResponse); // the state of an own change set
  rpc Withdraw(WithdrawRequest) returns (WithdrawResponse);     // the author withdraws an own open proposal
}
```

- `Export`: the types (empty: all that the caller can read) → the document, the revision, the document hash.
- `Plan`: the document → the base revision, the canonical document and its hash, the object types, the operations
  (`magrathea.raft.v1.Operation`, with the IDs of new objects), one line for each change, the `Effects` of
  `PreviewChangeSet` (with the risk class of §5), the number of deletions, the drift (§5.2), the managed scopes of the
  types, the approvals that the change set needs, and the warnings.
- `Propose`: the signed change set, the canonical document, `replace`, and the approvals of a human author
  (`-approve`) → the change set ID, the state, the revision when applied, the risk class, the effects hash.
- **`Propose` is idempotent** (plan 45 §8): when an open proposal of the same author has the same document hash and
  the same base revision, the server returns it and makes no new entry. Thus a CI job or `tofu apply` that runs again
  after a timeout waits for the same change set.
- `GetProposal` and `Withdraw`: only for change sets of the caller. `GetProposal` gives the state, the revision when
  applied, the risk class and the number of approvals (not the signed approvals: they contain the sessions of the
  approvers). A proposer can not call `ChangeService` (§6.2). `Withdraw` is a rejection by the author (plan 19: the
  author can reject the own proposal without a role and without a step-up).
- The client sets the origin: `config: <commit>` for the CLI, `tofu: <workspace>` for the provider of plan 45.
- The plan computes the operations on the server node, so that each client (the CLI, the OpenTofu provider of plan 45)
  gets the same difference. The client signs the change set; the state machine checks it (§8.3).

### 4.3 The difference

`Plan` compares each object type of the document with the export of the current revision. The order of the
operations: new groups and changed groups, profiles, IdPs, memberships, routes, exit nodes and offers, DNS records,
settings, nodes, options, then the policy and the identity rules, then the deletions (the policy first stops to name
a group, then the group goes). An object type that is not in the document gets no operation.

### 4.4 The rebase (question 319)

The change set binds to its base revision (question 70). When a different change set applies first, the proposal is
in `conflict` (plan 19); its approvals are not valid. The tool runs `config propose` again on the new base.
`config propose -wait` gives the exit code 4; the OpenTofu provider proposes again (plan 45). A human approves again.
A change set in conflict does not count in the limit of open proposals (§6.5).

## 5. Deletions and the drift report

### 5.1 The rules for deletions

- **The document controls only the object types that it lists.** A missing top-level key changes nothing. A key with
  an empty value (for example `dns: {records: []}`) deletes all objects of the type: `config plan` warns.
- **The document never deletes devices, users or tokens**: they are not object types (§2.3).
- **A deletion makes the risk class higher.** In a change set with a document, each deletion operation (`DeleteGroup`,
  `DeleteDNSRecord`, `DeleteRoute`, `DeleteExitNode`, `RemoveIdp`, an offer with `clear`, a setting without a value,
  a member that goes) has at least the class medium. Five or more deletions, or the deletion of all objects of a type,
  make the change set high (four-eyes with two or more admins). The function is part of `operationsRisk` in
  `internal/fsm`: the preview, the review and the state machine use the same function (plan 19).

### 5.2 The drift report

- The state records, for each object type, the last applied change set with a document: the revision, the document
  hash, the origin and the canonical section of the type (§8.4).
- **Drift** is a change of an object type after that revision, without a document: a change set of a frontend, a
  rollback, or an event (for example a removed user that was a member). `config plan` and `config status` list the
  revisions with the author, the time and the lines of the changes, and the difference between the last document and
  the current state.
- Changes in a frontend stay permitted in an object type that is not managed (option (a) of IDEA-0034). The drift
  makes them visible.

## 6. The proposer

### 6.1 The identity and its token

- A **proposer** is a service identity of a network: a name, an Ed25519 public key, the object types that it can
  propose (`-types`), an expiry (default 90 days, at most 365 days), the user who made it. It is not a user: it has no
  role, no session, no device and no overlay address.
- **The proposer token** (the kind `proposer` in the lists of tokens) is the text `MGP1:…`: the network ID, the
  network fingerprint, the endpoints of the nodes (as a join descriptor, plan 03), the proposer ID and a 32-byte seed.
  The CLI makes the Ed25519 key from the seed (as the token proof key, F21). The state has only the public key.
- The token is a secret. `admin proposer create` shows it one time, or writes it with `-out` (mode 0600). The CI keeps
  it in its store of secrets.
- The proposers have their own operations and their own table, not the table `tokens`: an enrollment can never find a
  proposer token (a join with it is refused before each other check; a test).
- A new token for a proposer is a new proposer (rotation: create, then revoke the old one).

### 6.2 What a proposer can do

| A proposer can | A proposer can not |
|----------------|--------------------|
| `ConfigService.Export` of its object types | read other object types, users, devices, the audit log, the change sets of others, a secret |
| `ConfigService.Plan` of a document of its object types | approve a change set: the state machine refuses an approval without a user |
| `ConfigService.Propose` of a document of its object types | propose an operation outside its object types or outside §2.2 (the state machine checks it) |
| `GetProposal` and `Withdraw` of its own change sets | call each other procedure of the API (the server refuses each procedure that is not in the list) |
| | set a secret (§3.4), use the agent socket, enroll, log in |

- A change set of a proposer always has a document (§8.2).
- For the role checks of the operations, a proposer counts as an `admin` in its object types; it never counts as an
  `owner`, and it never counts as an approver.

### 6.3 The authentication

- A request of a proposer is a signed request (plan 16) with the key of the proposer: a timestamp, a nonce and the
  target node; the nodes refuse replays. The server finds the key in the table of the proposers when no device has the
  key ID, and puts the proposer (not a device) into the context of the request.
- A proposer that is revoked or expired is refused (401), as a revoked device.
- The proposer reaches the API port of the server nodes (the endpoints of the token), with the TLS pins from the
  manifest chain (the CLI checks the chain from the fingerprint, as an agent before a join). Not through the edge
  (ADR-0054): an open point (§14, A).

### 6.4 The approval of a change set of a proposer

- Plan 22 says: a change set applies only with the approval of its author. A proposer can not approve. For a change
  set of a proposer, this rule becomes: **a change set of a proposer applies only with the approval of an active user
  with the role `owner` or `admin`**, and then with the approvals of its risk class (plan 19).
- **Each approval needs a step-up for this change set** (the rule of F31, `check/human-approval`), also for the risk
  class low: a change set of a proposer has an origin. A process of a user with the session file can thus not approve
  it. With `check/fixes-0.45` (S-303), each approval needs the stronger one of the step-up of the author and of the
  approvers of the approval table (plan 50): a human takes the place of the author, and the state machine can not
  say which approval it is.
- **Four-eyes counts humans only.** The proposer is not an approver. A high or critical change set of a proposer needs
  two different owners or admins when the network has two or more (or one owner with break-glass, ADR-0035).
- No automatic approval (plan 11): this stays for all risk classes.
- The review in each frontend shows the proposer as the author ("proposer ci-main, made by alice"), the origin with
  "not verified", the document hash and the drift.

### 6.5 The limits

Technical defaults (decided by the agent, 2026-12-04):

- On each node, for each proposer: at most 60 calls of `ConfigService` in an hour, of which at most 12 `Propose`
  (`internal/ratelimit`). An answer over the limit is `ResourceExhausted` with the time to wait. `GetProposal` has
  its own limit: 120 calls in an hour (burst 20); `config propose -wait` of a proposer polls each minute (S-234).
- In the state machine: at most 3 open proposals of a proposer on the current base revision; the next proposal is
  refused with the hint `-replace`.
- A change set of a proposer expires after 7 days (as each proposal).

### 6.6 The operations of the proposers

- `CreateProposer` (new; **critical**: a new principal that can put change sets into the queue of the admins). An
  `owner` or `admin` makes it.
- `RevokeProposer` (new; low: less access). The revocation also rejects the open proposals of the proposer (reason
  "proposer revoked").
- The audit events: `proposer.created`, `proposer.revoked`, `config.proposed` (the proposer or the user, the origin,
  the document hash, the object types), the existing `change_set.applied` and `change_set.rejected`. The webhook event
  `change_set.proposed` (plan 41 §2.3) also comes for a change set of a proposer.

## 7. Managed scopes

### 7.1 The rule

- `SetManagedScopes` (new, **critical**, also to remove a scope: a less strict rule is critical, plan 11) marks object
  types of §2.2 as **managed**. Optional: for each type, a list of proposers (`-only`).
- In a managed object type, the state machine accepts an operation only in a **change set with a document** whose
  object types include that type (§8.3). With `-only`, the author must also be one of the listed proposers.
  `SetManagedScopes` accepts only active proposers that a scope adds; a revoked or expired proposer that is already
  in a scope stays possible, so that the owner can replace it or remove the scope (S-235). `config status` warns.
- `DeleteGroup` counts as an operation of the types groups, memberships, exits and settings: the deletion removes
  the memberships, the exit bindings and the settings of the group (S-223).
- Each other change set with an operation of a managed type is refused, with the reason "the object type dns is
  managed by a file: change the file, or use break-glass". The state machine on each node enforces it (ADR-0014); a
  frontend only shows the reason earlier.
- **Break-glass** (ADR-0035): a change set with a root approval of the offline root and the approval of an owner
  passes a managed scope, with each risk class. The audit event and the security alert of ADR-0035 come, with the
  reason "managed scope". Without an offline root, the way out is `config unmanage` (critical, four-eyes).
- Events stay possible in a managed type: a revocation, a removed user, an enrollment. They show as drift (§5.2).
- A rollback (`change rollback`) of a revision with an operation of a managed type is a direct change: it needs
  break-glass. The way without break-glass is `git revert` and `config propose`.

### 7.2 What a managed scope guarantees, and what it does not

- It guarantees: each change of the type (except break-glass and events) is a complete, canonical document of the
  type, with its hash in the revision; after the change, the export of the type is equal to that document (§8.3).
  Thus the file in git and the state are the same after each approved document.
- It does not guarantee that the document came from the repository, or that the pull request had a review: the server
  nodes can not verify git. `-only <proposer>` binds the scope to the token of a CI job, which is the nearest control.
- The approval does not change: a document from the repository needs the same human approvals as each change set.

### 7.3 The conflict with the resilience (ADR-0002)

A managed scope makes a fast change in an incident slower (for example a change of the policy that stops an attack).
Written down: the revocation of devices and users stays possible (events); a policy change needs a commit and a
proposal, break-glass, or `config unmanage`. With `-only`, an outage of the CI also blocks the documents of humans.
The default is a scope without `-only`: each document change set of an owner or admin passes, so a human can propose
from the own machine when the CI is down. The admin can select `-only` (open point §14, B). The runbooks (plan 41)
get the steps.

## 8. The state machine and the wire formats

### 8.1 New operations and fields (`raft.proto`)

| Change | Content | Risk |
|--------|---------|------|
| op 90 `CreateProposer` | id, name, public key (Ed25519, 32 bytes), key ID, object types, `expires_ms` | critical |
| op 91 `RevokeProposer` | proposer ID | low |
| op 92 `SetManagedScopes` | the list of (object type, proposer IDs) | critical |
| op 93 `SetGroupDescription` | group ID, description | low |
| `IdpClient.keep_sealed` (field 5) | keep the current sealed secret (§3.4) | – |
| `ChangeSet.proposer_id` (10), `document_hash` (11), `document_types` (12) | the author is a proposer (`author_user_id` empty); the hash and the types of the document | – |
| `ProposeChangeSet.document` (4), `replace` (5) | the canonical document; withdraw the older open proposals of the author | – |
| `Approval.proposer_id` (10) | only a rejection of the own change set (`Withdraw`) | – |

The numbers of release 0.40 (the table of the numbers of plans 43 and 47, set at the start of step a, 2026-12-08: the
next free numbers; a number is never used two times):

| Kind | Plan 43 | Plan 47 (steps c to g in 0.40, question 424) |
|------|---------|----------------------------------------------|
| operations (`Operation.op`) | 90 to 93 (above) | 94 to 99 (reserved; the steps give them in order) |
| `Approval` | 10 `proposer_id` | 11 to 13 (reserved for §7.3 and §7.5 of plan 47, step g) |
| `ChangeSet` | 10 `proposer_id`, 11 `document_hash`, 12 `document_types` | – |
| `ProposeChangeSet` | 4 `document`, 5 `replace` | – |
| `IdpClient` | 5 `keep_sealed` | – |
| `CommandType` | – | 59 and the next (reserved; the steps give them in order) |
| state migrations | 64 (the proposers, the managed scopes, the documents of the configuration) | 65 and the next (in the order of the steps) |

### 8.2 The command `ProposeChangeSet` version 3

- The envelope version 3 of `COMMAND_TYPE_PROPOSE_CHANGE_SET` carries the new fields. The state machine checks:
  - the author: a user (as version 2), or a proposer that is not revoked and not expired; the signature of the change
    set with its key (purpose `change-set`);
  - a change set of a proposer has a document, only operations of the object types of the document, and only types
    of the proposer;
  - each operation is an operation of §2.2 when the change set has a document;
  - the limits of §6.5 and the rules of §6.4.
- `ApproveChangeSet` refuses an approval (decision approve) without a user, and accepts a rejection of a proposer only
  for its own change set.

### 8.3 The check of the document

When a change set has a document, the state machine:

1. checks that the SHA-256 of `ProposeChangeSet.document` is `ChangeSet.document_hash` (the signed body binds it);
2. parses the document with `internal/netdoc` (the version of the document is a feature of the gate, §8.5);
3. runs the operations in the savepoint of the review (as `settle`, plan 19);
4. compares, for each type of `document_types`, the export of the state after the operations with the canonical
   section of the document. A difference refuses the change set ("the state after the change is not the document:
   plan again"). An event between the plan and the proposal can cause it.

Thus the document hash in the review is the content of the change, not only a label. The export is deterministic: it
uses only the replicated state and the code of the binary, and the gate makes sure that all nodes have the same
format version.

### 8.4 The state

A state migration adds the tables `proposers` (ID, network, name (unique), public key, key ID (unique), object types,
the user who made it, created, expires, revoked), `managed_scopes` (network, object type, proposer IDs) and
`config_documents` (network, object type, revision, document hash, origin, canonical section; only the last row for
each type), and the column `change_sets.proposer_id`. `Revision` in `change.proto` gets the field `author_proposer`.

### 8.5 The feature gate (plan 23)

Each new part needs its gate; the state machine checks the gate with the replicated state only:

- `op/<n>` for each new operation, as each operation (the numbers come at the implementation: release 0.35 gave 78 to
  81 to plan 47);
- `cmd/3/3` (`ProposeChangeSet` version 3: the proposer as an author, the document);
- `check/config-document`: the deletion rule of §5.1, `IdpClient.keep_sealed` (an old node would drop the secret: the
  state would differ), the check of §8.3, and the document version 1;
- a later document version gets its own feature (`config/document-2`).

No device feature: the agents do not change. The upgrade test of the release (plan 14) checks that a proposer and a
document change set are refused while one node has the old release.

## 9. The frontends

- **The review** in the CLI (`change show`), the TUI, the web GUI and the Android app: the author as a user or as a
  proposer (with the user who made it), the origin with "not verified", the document hash and its object types, the
  drift, and the deletions. The approval of a change set of a proposer asks for the step-up for this change set.
- **The web GUI** (all admin functions, plan 29): a page "Configuration" with the managed scopes, the last document of
  each type, the drift, and the proposers (create, which shows the token one time; revoke).
- **The TUI and the Android app** show the proposals of proposers in the list of change sets and approve them as
  other proposals; the management of the proposers and of the managed scopes is in the CLI and the web GUI (a default
  by the agent, 2026-12-04).
- **A refused direct change** in a managed scope: each frontend shows the reason of the state machine. The web GUI
  marks a managed object type on its pages ("managed by a file").
- **The MCP server** gets no new tool in this design; its proposals stay as plan 22. A proposal of MCP in a managed
  scope is refused as each direct change.

## 10. Security

### 10.1 The proposer (attackers of plan 39)

| Attacker | What it can do | Controls | Stays |
|----------|----------------|----------|-------|
| A1 with a stolen proposer token (a leak from the CI or the repository) | propose change sets in the types of the proposer; read the export of these types | no approval, no secret, no other procedure (§6.2); the human approval with a step-up for this change set at each class; the review with the effects; the rate limits and 3 open proposals; the expiry; revoke (low) | the export of its types: the policy, the group names, the logins of the members, the DNS names (P-C, P-PRIV); proposals as noise |
| A10 (here: the repository and the CI of the configuration) | put a harmful change into a large document; a false commit in the origin | the effects of the state machine, not the text of the pull request, are the review (IDEA-0034); the deletion rule; the risk classes; the origin marked "not verified"; the document hash; four-eyes for high and critical | a human who approves without a review; this is the same for each proposal (plan 22) |
| A5 (an insider) | make a proposer and use it to pass four-eyes | `CreateProposer` is critical (four-eyes); the proposer is never an approver; four-eyes counts humans only | one owner of a network without a second owner (as today) |
| A6 (one compromised server node) | false answers of `Export` and `Plan`; hold back proposals | the state machine on each node checks the signature of the proposer (the key from the state), the document (§8.3), the effects hash of each approval and the managed scopes; a node can not make a change set of a proposer without its key; the signed requests have a target node (no replay on another node) | a false plan misleads the CI until the proposal (the state machine refuses a change set whose state is not the document); a node can delay (as today) |
| A7b (malware in the account of an admin) | approve a proposal with the session file | the step-up for this change set (F31): the password and the TOTP code, or a passkey | as today: A7b with the factors of the user |
| A2 | read or change the requests of the CI | TLS with the pins of the manifest chain; signed requests | the metadata (which host calls the API) |

### 10.2 The managed scopes

| Attacker | What it can do | Controls | Stays |
|----------|----------------|----------|-------|
| A5 (an insider) | change a managed type without the file | the state machine refuses it on each node; break-glass needs the offline root and gives an alert; `config unmanage` is critical (four-eyes) | an owner with the offline root (ADR-0035, as today) |
| A4, A7b | the same | as A5; a frontend that ignores the scope gets no more permissions (ADR-0014) | – |
| A6 | apply a direct change | the state machine of the other nodes refuses it | a majority of compromised voters (as each Raft decision) |
| A10 (the CI) with `-only` | block the changes of the scope (an outage or a lost token) | break-glass, `config unmanage`, a new proposer (critical) | slower changes in an incident (§7.3) |

### 10.3 Plan 39

At the implementation, plan 39 §4 gets two rows (the proposer; the managed scopes) with the content of §10.1 and
§10.2, and A1 gets the proposer token as an entry point.

## 11. Tests

- **`internal/netdoc`**: the parser (unknown and duplicate keys, anchors, tags, wrong version, size); the canonical
  writer; the round trip on the states of the fixtures (`parse(export(s))` exports the same bytes; `Plan` has no
  operation); the difference for each object type (add, change, delete, the order of §4.3); the secrets (an export has
  only references; a missing secret is an error). A fuzz target `FuzzNetworkDocument` (the parser and the round trip of
  each document that it accepts) runs in `check` shortly and in `fuzz-long`.
- **`internal/fsm`**: `TestProposerChangeSet` (the signature with the key of the proposer; a revoked or expired
  proposer; operations outside its types; an operation of §2.3; an approval without a user); `TestProposerApproval`
  (the approval of an owner or admin with the step-up for this change set at the class low; four-eyes counts humans
  only; break-glass); `TestDocumentCheck` (§8.3: a wrong hash, a state that is not the document); `TestDeletionRisk`;
  `TestManagedScopes` (a direct change is refused; a document passes; `-only`; break-glass; an event passes; a
  rollback is refused); `TestProposerLimits` (3 open proposals, `replace`); `TestRevokeProposer` (the open proposals
  end); `TestKeepSealed` (a proposer can not set a sealed value); `TestConfigGate` (refused until each node reports the
  features).
- **Through the API** (`internal/admin`, `internal/server`): `TestConfigExportPlanPropose` (a user exports, edits,
  plans, proposes, approves; the revision has the document hash); `TestProposerAuth` (only the five procedures; each
  other procedure is refused; a replay is refused; an expired and a revoked proposer); `TestProposerRateLimit`;
  `TestExportNoSecrets`; `TestEnrollRefusesProposerToken`; `TestConfigDrift`; `TestConfigRebase` (a conflict, then a
  new proposal); `TestProposeIdempotent` (the same document on the same base gives the same change set).
- **The CLI and the frontends**: `TestConfigUsage`, the exit codes of `-detailed-exitcode` and `-wait`; the review in
  the web GUI and the TUI (a proposer as the author, the origin "not verified").
- **A VM test `config`** (`nix/tests/config.nix`): a server node with an offline root, the laptops of Alice (owner) and
  Bob (admin), `web`, and a host `ci` without an agent with a git repository. Alice exports, commits; Alice makes a
  proposer (critical: Bob approves); the token goes to `ci`. `ci` changes the policy and a DNS record, runs `config
  plan` (the effects) and `config propose`; nothing changes; `ci` can not approve and can not read the devices; Alice
  approves with the step-up, and `web` becomes reachable as the policy says. Alice adds a DNS record in the CLI:
  `config plan` on `ci` shows the drift. Alice and Bob make `policy` and `dns` managed: a direct change of Alice is
  refused; break-glass with the root key passes with an alert. `ci` deletes all DNS records: high, four-eyes. Two
  proposals: one applies, the other is in conflict, `ci` proposes again. Revoke: `ci` is refused, its open proposal
  ends. The test prints the plans, the reviews and the audit events into the log.
- **The upgrade test** of the release (plan 14): §8.5.

## 12. Documentation

- A new page `doc/admin/declarative-configuration.md`: the layers, the document and its object types, export, plan,
  propose, the deletions, the drift, the secrets, the proposers (create, the CI, revoke, the rotation), the managed
  scopes, break-glass, the limits of §7.2, an example of a CI job.
- `doc/admin/changes.md`: the change sets of proposers, the approval rule of §6.4, the refusal in a managed scope, a
  rollback in a managed scope.
- `doc/admin/runbooks.md`: a stolen proposer token; a fast change in a managed scope (§7.3).
- Notes with links in `doc/admin/policy.md`, `dns.md`, `routing.md`, `client-settings.md`, `users.md` (a proposer is
  not a user), `doc/admin/README.md`, `doc/README.md`, `doc/concepts.md` (the network document, the proposer),
  `doc/frontends.md` (the `config` commands), and the status in `README.md`.
- The plans: 11 (the export exists; the proposer rule), 14 (the VM test), 15 (the tables), 16 (the wire formats), 19
  (the risk table: the new operations and the deletion rule), 22 (the author rule of §6.4), 39 (§10.3), the slides.

## 13. Steps

| Step | Release | Content | Tests |
|------|---------|---------|-------|
| a | 0.40; done: `internal/netdoc` (the schema of §3.6, the parser, the writer, the hash), `fsm.ExportDocument`, `ConfigService.Export`, `config export`, the MCP tool `export_config` | `internal/netdoc`: the schema of all object types of §2.2, the parser, the canonical writer, the export from the state; `ConfigService.Export`; `config export` | the round trip, the parser, the fuzz target |
| b | 0.40; done: `netdoc.Diff` with `fsm.DocResolver`, `SetGroupDescription` (operation 93), `IdpClient.keep_sealed`, `ConfigService.Plan`, `config plan`, the MCP tool `plan_config` | `ConfigService.Plan`, the difference (§4.3), the secrets by reference (`keep_sealed`), `SetGroupDescription`; `config plan` | the difference of each type; `TestExportNoSecrets` |
| c | 0.40; done: `ProposeChangeSet` version 3 (the check of §8.3, the approval checks again, the devices of a group stay, `replace`), migration 64, `ConfigService.Propose` (idempotent), `config propose` with `-commit`, `-replace`, `-wait`, `-approve`, `-secret`; `GetProposal` and `Withdraw` move to step e (only a proposer needs them: a human uses `change reject`) | `ProposeChangeSet` version 3 for users: the document, the check of §8.3, the origin, `config propose` (`-commit`, `-wait`, `-approve`, `-secret`, `-replace`), `GetProposal`, `Withdraw`; the gate | `TestDocumentCheck`, `TestConfigExportPlanPropose`, `TestConfigRebase` |
| d | 0.40; done: the deletion rule in the state machine and `fsm.PreviewDocument`, `config_documents`, `fsm.Drift`, `ConfigService.Status`, the drift in `Plan`, `config status`, the MCP tool `config_status` | the deletion rule (§5.1), the state of the last documents, the drift report, `config status` | `TestDeletionRisk`, `TestConfigDrift` |
| e | 0.40; done: operations 90 `CreateProposer` (critical) and 91 `RevokeProposer` (low), `ChangeSet.proposer_id`, `Approval.proposer_id` (the withdrawal), migration 68 (`change_sets.author_user_id` can be empty), the approval rule of §6.4 and the limit of 3 open proposals in the state machine, the authentication of a proposer with an allow-list of the five procedures, `GetProposal`, `Withdraw`, `ListProposers`, the rate limits, the token `MGP1:` (`ProposerToken`), `admin proposer create|list|revoke`, `config withdraw`, the environment variables of the token | the proposer: the operations, the token, the authentication, the approval rule, the limits, `admin proposer` | `TestProposerChangeSet`, `TestProposerFourEyes` (fsm), `TestProposerAPI` (admin) |
| f | 0.40; done: operation 92 `SetManagedScopes` (critical, with its undo), the check in the state machine (a guard of the review: the change set waits, and only break-glass applies it), the managed types in `Status` and MCP, `config manage`, `unmanage`, the runbooks | the managed scopes, break-glass in a scope, `config manage` and `unmanage` | `TestManagedScopes` (fsm), `TestManagedScopesAPI` (admin) |
| g | 0.40; done: the author as a user or a proposer (with its maker), the document hash and types in the review of the CLI, the TUI, the web GUI and the Android app; the web GUI page "Configuration" (the managed scopes, the last documents and the drift, the proposers: create with the token one time, revoke); the note "Managed by a file" on the pages of a managed type | the frontends (§9) | `TestConfigPage`, `TestConfigProposerCreate`, `TestChangesByProposer` (gui), `TestReviewOfProposer` (tui) |
| h | 0.40; done: the VM test `config` (§11; a host `ci` without an agent; no traffic test of `web`: the policy and the DNS records are checked in the state), the notes in `doc/` (concepts, policy, DNS, routing, client settings, users, the indexes), the rows of plan 39, the notes in plans 11, 14, 15, 16, 19 and 22 | the VM test `config`, the documentation, plan 39 | the VM test `config` |

The steps a to d add no new trust path (IDEA-0034). Steps e and f add one each: before them, a security round (the
skill `security-round`) reads §10. The steps go in the order of the table.

Defaults of the agent for step e (2026-12-09):

- A proposer can not call `Status` (the five procedures of §6.2 only); a user withdraws with `change reject`, so
  `Withdraw` is only for a proposer; `GetProposal` is for both.
- The token has the targets of the agent of the admin who makes it (the overlay and the underlay addresses, with the
  pins); the CI tries them in order. A new address of a node needs a new token (or the CI uses an underlay address
  that stays).
- A proposer is never the author of an operation outside the document types (`CreateProposer` refuses a proposer as
  its author anyway), and it counts as an admin inside its types (owner operations are refused).
- The proposer key is Ed25519 from the seed of the token; its key ID is the ID of a device key (a key that a device
  has is refused).
- Step g: the TUI and the Android app show a proposer by its ID (they do not read the list of the proposers); the
  CLI and the web GUI show its name and its maker. The web GUI marks a managed type on the pages Policy, DNS,
  Routes, Exit nodes, Groups, Profiles and tokens, Settings and Advanced.
- Step f: a change set without a document in a managed type is not refused at once: it waits as a proposal with the
  guard of the review (as plan 50 §5), because break-glass approves a proposal; an APPLY with the approvals is
  refused with the reason. The scopes before the change count.

## 14. Decided points

- **A. The proposer through the edge** (question 329; the owner decided on 2026-12-04, as recommended): not in this
  design; a CI job reaches the API port of the server nodes. The edge would see the requests of the proposers
  (ADR-0054); a later idea can add it.
- **B. The default of a managed scope** (question 330; the owner decided on 2026-12-04, as recommended): without `-only`
  (each document change set of an owner or admin passes), so that a human can propose when the CI is down; `-only` is an
  option (§7.3).
- **C. The state of a proposal for plan 45** (the lead, 2026-12-04): a proposer calls no procedure of
  `ChangeService`, because `GetChangeSetResponse` has the signed approvals with the sessions of the approvers. Plan 45
  uses `ConfigService.GetProposal`.

## The review of 2026-12-05 (release 0.40; questions 382 to 385)

- The numbers: the table of §8.1 has no numbers any more (78 to 83 are the operations of plan 47 and of
  `oidc.local_credentials`, plan 44 takes the next ones in 0.37): the next free ones at step a, in one table with plan
  47 (also the field numbers of `Approval`: plan 47 §7.3 needs fields there too); the migration from 59 on.
- The operations since 2026-12-04: `SetOidcLocalCredentials` in §2.4 (a login rule), `RemoveLocalCredentials` in §2.3
  (an identity), the targets of plan 44 in §2.3 (functions of the owners with secrets), the documents of the admins
  in version 1 (question 382: an object type `documents`, not the generated notices).
- The sizes: the document and the change set together below the limit of the API (1 MiB), the limit of the policy to
  match, or a larger limit only for `ConfigService`.
- `internal/netdoc` has the schema, the parser, the writer and the difference, not the export from the state (plan 45
  imports `netdoc` without SQLite); the export is in `internal/fsm` or a sibling package.
- The state machine never parses YAML (question 385): `ProposeChangeSet` carries the canonical sections; the state
  machine makes its own export with the writer in the binary and compares the bytes and the hash; the format version
  has a gate (`config/document-1`).
- The author of a change set is a user in the code (the signer of the envelope, `userRoles`, `authorApproved`): the
  proposer is a separate principal type with the roles of an admin inside its types (§8.2 names the places), not an
  ID of a user. The server: a separate middleware for the proposer with an allow-list of the five procedures (fail
  closed), and a test that each other path is refused.
- The environment variable of the token: `MAGRATHEA_PROPOSER_TOKEN_FILE` first, then `MAGRATHEA_PROPOSER_TOKEN`
  (plan 45).
- MCP (question 348): each new read field has a tool or an exception (`TestParity`); `document_hash` is shown (an
  exception to the redaction by the name), the body of the document only with `-show` (it has the logins).
- Break-glass in a managed scope at each risk class: the new rule of a root approval for low and medium in §8.2.
- The gaps: the schema of the 12 types (step a); `SetGroupMembers` replaces users and devices (the difference copies
  the devices of the base; a test with a device that comes between the plan and the apply); the risk class of
  `SetManagedScopes` with `-only` (critical); the upgrade test `upgrade-v0.39.0`; a proposer on a hosted CI runner
  reaches the API port from the internet (§10, the documentation).

## 15. Related

- Questions 70, 91, 317 to 319; ADR-0002, ADR-0014, ADR-0021, ADR-0027, ADR-0035, ADR-0043, ADR-0052, ADR-0054,
  ADR-0073.
- IDEA-0034 (this design), IDEA-0001 (the GitOps import: realized by this design), IDEA-0036 and plan 45 (the
  OpenTofu provider uses `ConfigService` and the proposer), IDEA-0035 and plan 44 (the targets of the backups are
  owner functions: not in the document).
