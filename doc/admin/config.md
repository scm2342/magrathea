# The network configuration as a document

You can keep the network configuration as one YAML document in git, and change the network through it. Git shows what
changed and when. The document has:

- the policy, the groups and their users, the profiles;
- the DNS records, the routes, the exit nodes and their offers;
- the client settings of the network, of the profiles and of the groups;
- the settings of the server nodes as participants, the network options;
- the identity providers and the identity rules;
- the Kubernetes clusters, the WireGuard bridges, the services of devices and the workload classes.

## Change the network with a document

You need the role `owner` or `admin`, and a session (`magrathea login`).

1. Export the current configuration, and commit the file to git:

   ```sh
   magrathea config export -out home.yaml
   ```

2. Edit the file.
3. Show what the document changes. This changes nothing ([The plan of a document](#the-plan-of-a-document)):

   ```sh
   magrathea config plan home.yaml
   ```

4. Propose the document. The review shows the risk class ([Propose a document](#propose-a-document)):

   ```sh
   magrathea config propose home.yaml
   ```

5. Approve the proposal with a step-up for this change set. With four-eyes, a second owner or admin approves it:

   ```sh
   magrathea change approve <change set ID>
   ```

6. Check the result. `magrathea config status` shows the revision and the hash of the applied document
   ([The drift](#the-drift)).

## Export a document

```sh
magrathea config export -out home.yaml               # all object types
magrathea config export -types policy,groups         # only some object types
```

- The roles `owner`, `admin`, `approver` and `viewer` can export.
- **The document has no secret.** A client secret of an identity provider is only a reference
  (`secret: {ref: idp/<name>/<kind>}`).
- **The memberships have the logins of the users: treat the file as personal data.** `-out` writes it with the mode
  0600.
- The document names each object (a group, a device, a server node, an identity provider), never by its ID. It names
  users and devices, but they are not objects of the document: it does not make them.
- The form is canonical: the same configuration always gives the same bytes. The command prints the revision and the
  SHA-256 of the document (the document hash) on the standard error.
- A value that is the default of its setting is not in the document (for example the claims of an identity provider,
  or its refresh interval of 1 hour). Each network option is in the document.
- Durations have one unit: `d`, `h`, `m`, `s` or `ms`, for example `30d`. `-1ms` means "off" for `browserMaxAge`
  and "unlimited" for `unreachableGrace` of an IdP.

### Object types that are not always in the export

The export of all object types has these types only when the network uses them:

| Type | In the export when the network has | Not in the type |
|------|------------------------------------|-----------------|
| `k8sClusters` | a Kubernetes cluster ([Kubernetes Services](kubernetes.md)) | |
| `wireguard` | WireGuard ranges, the WireGuard gate on, a bridge or an offer. The type has the ranges, the gate (`maxLifetime`, `peersPerUser`), the bridges and the offers. | the peers (each peer has the key of a client and an owner) |
| `services` | the gate of the services on, a service of an admin or an offer ([Services of a device](services.md)). The type has the gate (`off`, `profiles` or `all`), the services of the admins and the offers. | the services that devices publish: a document does not change or remove them |
| `workloadClasses` | a workload class ([Workload classes](workloads.md#the-network-document)) | the tokens and the state of a class |

An example of `services`:

```yaml
services:
  gate: profiles
  services:
    gitlab: {hosts: [web1, web2], ports: [22, 443], groups: [share-git], zoneNames: [git]}
  offers:
    - {profile: web, groups: [share-web], max: 3, zoneNames: ["web*"]}
    - {group: staff, own: true, max: 3, lifetime: 8h, approval: none}
```

`hosts` are devices of a profile, by name. `max` is necessary. The offer of a group needs a `lifetime`; `own` is only
for the offer of a group, `zoneNames` only for the offer of a profile. `approval` is `admin` (the default) or `none`.
`identity: true` is the identity of the caller for the backends. `identityStrict: true` of a service or an offer is
the option [`identity: strict`](service-identity-modes.md#identity-strict); it needs the feature gate
`services/identity-cert`.

A key of an option that is not in the document is off, as each other default: a service, an offer or a workload class
without `identityStrict`, and a namespace entry without `identityStrict`, are not strict. When the key is not in the
document and the option is on in the network, the plan changes the object (for example `~ service gitlab`) and
turns the option off.

### Limits of devices in the document

A group, a profile and the network option `idle` have the idle limit and the confirmation limit of their layer
([Idle devices and network access](network-access.md#the-idle-limit-and-the-confirmation-limit)):

```yaml
groups:
  contractors: {description: External staff, confirm: 8h}
  trusted: {confirm: 180d}
profiles:
  web: {idle: 30d, confirm: 90d}
options:
  idle: {user: 90d, service: 180d, confirmUser: 12h, confirmService: 360d}
```

- `idle` and `confirm` of a group or a profile are optional. A missing key means "no value of this layer": the value
  of the layer above applies. `0s` means "off".
- The network option `idle` has all four values; `0s` means "off".
- The network option `maxDevicesPerUser` is the number of devices that each user can have; `0` means "no limit". The
  own value of one user is not in the document (`magrathea admin user device-limit`).

## The plan of a document

`magrathea config plan` shows what a document would change in the network. It changes nothing.

```sh
magrathea config plan home.yaml
magrathea config plan -detailed-exitcode home.yaml   # the exit code 0: no change, 2: changes, 1: an error
```

The output has:

- the base revision and the document hash;
- one line for each change (`+` new, `~` changed, `-` deleted);
- the review: the risk class and the effects ([Changes and audit](changes.md)). The review needs the role `owner` or
  `admin`; for the other roles, a warning says that there is no review.

The server node calculates the operations. When the network changes during the plan, the command fails: plan again.

With `-detailed-exitcode`, a missing file gives the exit code 1. An unknown flag stops each command with the exit code
2, so a CI job first checks the flags with a run without `-detailed-exitcode`.

### What a document changes and deletes

The document controls only the object types that it has. An object type with an empty value (for example
`routes: {}`) deletes all its objects. For an object that is missing in a type of the document:

| Object | Effect when it is missing |
|--------|---------------------------|
| A profile, a server node, a network option | It stays (no deletion). A warning names the profiles and the server nodes. |
| A Kubernetes cluster (`k8sClusters`) | It is removed: its Services lose their devices. The profile of the cluster does not change. |
| A workload class (`workloadClasses`) | It is removed: its instances are revoked. The profile of the class does not change. |
| A WireGuard bridge (`wireguard.bridges`) | It is removed: its peers end, and a rollback does not bring them back. The host of the bridge does not change. |
| A service of an admin (`services.services`) | It is removed: its identities end. |
| An offer of services (`services.offers`) | It is removed. |
| `idle` or `confirm` of a group or a profile | The group or the profile loses the value of its layer. |

**A document can remove a limit of devices.** A document from an export before a change of a limit (for example
`magrathea admin group idle contractors -confirm 8h` in the CLI), or a document that you wrote by hand, removes that
limit. A longer limit is a change of the risk class high, and the review names the users and devices ([Idle devices and
network access](network-access.md#the-idle-limit-and-the-confirmation-limit)). Export the document again after each
change of a limit in another frontend.

Other rules:

- A document does not make or delete users and devices. A login, a device or a server node that the network does not
  have is an error.
- The document has only the users of a group: the devices in a group stay members.
- A group that an identity provider manages gets its members from the identity provider: it has no entry in
  `memberships`.
- A client secret of an identity provider with its reference stays as it is. A reference to a secret that the network
  does not have yet is an error.
- The ranges of `wireguard` (`ipv4` and `ipv6`, both or none) change only while the gate is off and no bridge has a
  pool (also a bridge that was deleted in the last 30 days). A document that changes the ranges has `maxLifetime: 0s`
  and no bridges.
- The name of a service does not change: a new name is a new service. A service changes only while the gate is
  `profiles` or `all`. A document that turns the gate on puts it on first; a document that turns it off puts it off
  after the services.

## Propose a document

`magrathea config propose` makes the plan, then a change set that the author signs. The change set goes through the
review and the approvals of its risk class ([Changes and audit](changes.md)). The roles `owner` and `admin` can
propose.

```sh
magrathea config propose home.yaml                     # it waits for the approval
magrathea config propose -approve home.yaml            # approve it at once, with the step-up for this change set
magrathea config propose -wait 10m home.yaml           # wait for the result (the exit codes below)
magrathea config propose -secret idp/corp/web=web.secret home.yaml   # a new client secret
```

- The origin of the change set is `config: <commit>`: the git commit of the folder of the file (`git rev-parse
  HEAD`), with `+dirty` when the file has uncommitted changes. `-commit` sets it. The review shows the origin; nobody
  verifies it.
- The approval of a proposal with an origin needs a step-up for this change set (the password and the TOTP code):
  `magrathea change approve <ID>`, or `-approve` in the same command.
- The server nodes check the document again: the state after the change must be the document. When the network
  changed after the plan, they refuse the change set: plan and propose again. The same document on the same revision
  gives the same change set again (for example after a timeout).
- `-replace` first withdraws your older open proposals of documents. The audit log has the event
  `change_set.rejected` for each of them, with the ID of the new proposal (`replaced_by`).
- Without `-wait`, the exit code is 3 when the proposal waits for approvals, and 0 when it applied.
- `-wait` waits for the result, at most for the duration. The exit codes: 0 applied, 3 the time ended and the
  proposal still waits, 4 rejected, 1 expired or in conflict (another change came first: plan and propose again).
- `-secret <reference>=<file>` gives a new client secret of an identity provider. The command seals it on your machine
  with the credential key of the network. **The secret is never in the document or in the plan.** A document with a
  reference to a secret that the network does not have needs `-secret`.
- Withdraw a proposal: `magrathea change reject <ID>`.
- A document that deletes is at least the risk class medium. Five or more deletions (also users that leave a group),
  or the deletion of all objects of a type, make it high: with two or more owners or admins, a second person
  approves.

### In the web GUI

The page **Configuration** (group Advanced) has:

- "Export": a download of the selected object types (`magrathea-network.yaml`).
- "Plan and propose": paste the document. Optional: the origin, the check box of `-replace`, and new client secrets
  as `<reference>=<secret>` lines. "Plan" shows the plan as a review and changes nothing. "Propose" in the review
  makes the proposal with the origin `config: <origin>` (default `config: web GUI`). The proposal waits for the
  approval on the page **Changes**, also your own approval (with the step-up).

## A proposer: documents from a CI job

A **proposer** is a service identity of the network for a CI job (for example a pipeline of the repository with the
documents). It is not a user: it has no role, no session, no device and no address in the network. It can export and
plan documents of its object types, propose them, read the state of its own proposals and withdraw them. It can not
approve, set a secret, or call other functions of the API.

```sh
magrathea admin proposer create -name ci -types policy,dns -out ci.token   # critical; prints the token one time
magrathea admin proposer list
magrathea admin proposer revoke ci                                         # low; its open proposals end
```

- The token (`MGP1:…`) is a secret: it has the key of the proposer, the network, its fingerprint and the API of the
  server nodes. Keep it in the secret store of the CI. The state of the network has only the public key.
- A new token is a new proposer: make a new one, put it into the managed scopes of `-only` (`config manage -only`),
  then revoke the old one.
- `-types` are the object types that it proposes. `-expires` ends it (default 90 days, at most 365 days).
- The token works when the change set of `create` is applied (critical: with two or more owners or admins, a second
  person approves).

In the CI, give the token in the environment. Then `magrathea config` acts as the proposer, without an agent:

```sh
export MAGRATHEA_PROPOSER_TOKEN_FILE=/run/secrets/magrathea-proposer   # or MAGRATHEA_PROPOSER_TOKEN=MGP1:…
magrathea config plan -detailed-exitcode network.yaml
magrathea config propose -replace -wait 24h network.yaml
magrathea config withdraw <change set ID>
```

- The CI connects to the API port of the server nodes (the addresses in the token; TLS with the pins of the token).
  The command first checks the manifests of the network from its fingerprint.
- A change set of a proposer always has a document and an origin, and only operations of its object types.
- The plan of a proposer shows the lines of its object types, the risk class and what the approval needs. It does
  not show the names of the devices (changed hosts, new certificates, reachability) or the logins of the drift. The
  person who approves reads the full review.
- **The approval:** a change set of a proposer applies only with the approval of an active owner or admin, with a
  step-up for this change set, at each risk class (`magrathea change approve <ID>`). Four-eyes counts humans only: a
  high or critical change set of a proposer needs two different owners or admins when the network has two or more.
- **The limits** on each server node: 60 calls of a proposer in an hour, of which 12 proposals; at most 3 open
  proposals of a proposer on one revision (then use `-replace`). Reads of the state of a proposal have a separate
  limit of 120 in an hour; `-wait` of a proposer reads the state each minute.
- The review names the proposer as the author, and the hash and the object types of the document. `magrathea change
  show` and the page Changes of the web GUI give its name and the user who made it. The TUI and the Android app give
  its ID ("the proposer prp_…"); MCP gives `proposer_id` in `list_proposals`. `magrathea admin proposer list` gives
  the name of an ID.
- In the web GUI, the page **Configuration** (group Advanced) lists, creates and revokes proposers. A new proposer
  shows the token one time, as a download. The page needs the agent of the device, as the CLI does.

## Managed scopes

A **managed** object type changes only through a document of the type. Thus the file in git and the state stay the
same.

```sh
magrathea config manage policy,dns                 # critical (also to remove a scope)
magrathea config manage -only ci dns               # only the documents of the proposer ci
magrathea config unmanage dns                      # critical
magrathea config status                            # also the managed types
```

- In a managed type, a change set without a document of the type does not apply: a change in the CLI, the TUI, the
  web GUI or MCP, or a rollback. It waits as a proposal, and the review says "managed by a file". Only break-glass with
  the offline root applies it (`magrathea change approve -root-key <file> <ID>`; refer to
  [Changes and audit](changes.md)). Withdraw it with `magrathea change reject <ID>`.
- With `-only`, only the documents of the listed proposers change the type. A document of a human waits too.
- When a proposer of `-only` is revoked or expired (also at the rotation of a token), only break-glass changes the
  type, and `magrathea config status` warns. Replace the proposer in the scope (`magrathea config manage -only <new
  proposer> <type>`), or remove the scope (`config unmanage`). A new scope accepts only active proposers.
- In the web GUI, the page **Configuration** sets the managed types (a check box for each type, and the names of the
  proposers of `-only`). The pages of a managed type (for example DNS or Policy) show "Managed by a file".
- The deletion of a group also changes the memberships, the exit nodes and the settings of the group. When one of
  these types is managed, the deletion needs a document of that type too (or break-glass).
- Events stay possible in a managed type: a revocation, a removed user, an enrollment. They show as drift.
### Limits of managed scopes

- A managed scope makes a fast change in an incident slower (for example a policy change that stops an attack): it
  needs a commit and a proposal, break-glass, or `config unmanage` (critical, four-eyes). The revocation of devices
  and users stays possible at all times. With `-only`, an outage of the CI also blocks the documents of humans.
  Without `-only` (the default), an owner or admin can propose a document from the own machine.
- The managed scopes guarantee that each change of the type is a complete document with its hash in the revision.
  They do not guarantee that the document came from the repository or that its pull request had a review: the server
  nodes can not verify git.

## The drift

`magrathea config status` shows, for each object type with an applied document, the revision, the origin and the
hash of the last document. It also shows the drift: the changes since that document that did not come from a
document (a change in the CLI, the TUI, the web GUI or MCP, a rollback, or an event), with their revisions, authors
and times. `config plan` shows the drift of the object types of the document too. The page Configuration of the web
GUI shows the same table. A change in a frontend stays permitted; the drift only makes it visible.

The MCP tools `export_config`, `plan_config` and `config_status` give the same results. `export_config` shows the
document only when `magrathea mcp` runs with `-show names`.

## Networks with older server nodes

A part of the document needs this release or later on all server nodes:

- `k8sClusters`: 0.47.
- `wireguard`: 0.50.
- `services`: 0.51.
- `workloadClasses`: 0.58.
- The values `idle` and `confirm` of a group, the values in hours, and a confirmation limit shorter than the idle
  limit: 0.55 (the feature gate `check/session-limit`).
- `maxDevicesPerUser`: 0.57 (the feature gate `check/device-limit`).
