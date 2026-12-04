# 45 – OpenTofu: a provider for the network configuration and a module for the hosts

This plan makes Magrathea usable from [OpenTofu](https://opentofu.org) (IDEA-0036). It has two parts: a provider that
proposes the network document of plan 43 as one change set, and a module (HCL) that deploys server nodes, the edge
and devices. The rule is the same as for the files of plan 43: OpenTofu describes and proposes; it never approves.

Decisions of the owner (2026-12-04, plan 06): both parts (question 323); a provider at once, on the API of plan 43
(question 324); a second Go module in this repository (question 325, ADR-0075); the provider authenticates as a
proposer (question 318); an approval after a rebase stays invalid (questions 70 and 319). This plan does not assign a
release (§9).

Plan 43 defines the network document (YAML, the field `version:`, one top-level key for each object type), the
commands `magrathea config export|plan|propose`, the Connect service `ConfigService` (`Export`, `Plan`, `Propose`)
and the proposer (a token of the kind `proposer`). This plan uses them and does not change them. §8 lists what this
plan needs from plan 43.

## 1. Goals

- A team keeps the network configuration (policy, groups, DNS, routes, settings) in the same repository as its
  hosts, and reviews both in the same pull request.
- `tofu plan` shows what Magrathea will do: the effects, the risk class and the changed hosts, and the drift from
  changes in a Magrathea frontend.
- `tofu apply` makes one change set for the network and waits for the approval of a human in a Magrathea frontend.
  OpenTofu can never approve, and its identity can not read secrets.
- A module deploys server nodes, the edge and devices in a cloud or on Kubernetes. The offline root key, device join
  files and other secrets are never in a variable or in the state of OpenTofu.
- The `magrathea` binary gets no dependency of the provider (ADR-0004, ADR-0075).
- Each statement of the documentation has a test, or the documentation says "not tested".

Not goals: users, devices, tokens and other identities in OpenTofu (users come through SCIM, plan 32); changes that
need the offline root (the root never signs in OpenTofu, ADR-0044); a Terraform test (§2.1).

## 2. The provider

### 2.1 The place, the build and the protocol (question 325, ADR-0075)

- The provider is the Go module `github.com/scm2342/magrathea/tofu/provider` in `tofu/provider/` with its own
  `go.mod` and `go.sum`. Its `go.mod` requires `github.com/scm2342/magrathea` with a `replace` to `../..`: the
  provider uses the code of the same commit, never an older release.
- The provider imports only these packages of the main module: the generated code in `gen/` (the Connect clients of
  `ConfigService` and `ChangeService`) and the packages of the client side that need only the standard library,
  protobuf and the code in `gen/`: `internal/apiclient`, `internal/sign`, `internal/tlspin` and
  `internal/manifest` (the Go rule for `internal/` permits it: the path of the provider starts with the path of the
  main module). A check keeps this list (§6.2). A new package in the list needs a review of its dependencies.
- The provider uses the Terraform plugin framework (`terraform-plugin-framework`, protocol 6). OpenTofu supports
  protocol 6. The binary is `terraform-provider-magrathea`, as the protocol of the providers requires.
- The protocol of Terraform is the same, thus the provider can also work with Terraform. The documentation and the
  tests use only OpenTofu; the state encryption (§4.2) is a function of OpenTofu only. The documentation says that
  Terraform is not tested.
- The provider has the version of the release (`release/VERSION`). It works with a cluster of the same release or
  later; a cluster without `ConfigService` answers "unimplemented", and the provider stops with the message "this
  cluster has no ConfigService (plan 43); update the cluster first".
- The flake builds the provider (`nix build .#tofu-provider`) with `buildGoModule`, `modRoot = "tofu/provider"` and
  its own `vendorHash` (the source is the whole repository, because the module uses `gen/` and `internal/`).
  `update-vendor-hash` also updates this hash. The derivation has the attributes of a provider of nixpkgs (the
  source address `registry.opentofu.org/scm2342/magrathea`), so that `opentofu.withPlugins` can use it.

### 2.2 The configuration of the provider

```hcl
provider "magrathea" {
  endpoints   = ["https://n1.example.org:4242", "https://n2.example.org:4242"]
  fingerprint = "033bc0c0…"   # the network fingerprint (magrathea admin node list): the trust anchor
  # token: from the environment variable MAGRATHEA_PROPOSER_TOKEN (recommended), or an ephemeral variable
}
```

- `fingerprint` is necessary. The provider verifies the signed manifests and the TLS keys of the nodes as the CLI
  does (`internal/manifest`, `internal/tlspin`, ADR-0048). There is no "insecure" option.
- The token is a token of the kind `proposer` (plan 43). The provider reads it from `MAGRATHEA_PROPOSER_TOKEN` or
  from the attribute `token` (sensitive). The documentation recommends the environment variable or an ephemeral
  variable of OpenTofu: a value in a normal variable can go into a saved plan file.
- The provider tries the endpoints in the order of the list, as the CLI does. It sends the origin
  `tofu: <workspace>` in each change set (`ChangeSet.origin`, plan 22): the frontends show it as "not verified".

### 2.3 The data sources: they make the document

A resource that writes alone (for example `magrathea_dns_record`) makes one change set and one approval for each
resource. The protocol of the providers can not put them together. Thus the data sources only make parts of the
document, as `aws_iam_policy_document` does, and do not write:

| Data source | Output |
|-------------|--------|
| `magrathea_policy` | the policy text from typed rules (`rule { from, to, ports, proto }`), or from text lines |
| `magrathea_groups`, `magrathea_dns_zone`, `magrathea_routes`, `magrathea_settings` | the part of the document for one object type, from typed blocks |
| `magrathea_document` | the full document: the `version:` and the parts above, or parts from `yamlencode()` and `file()`; it refuses two parts with the same top-level key |
| `magrathea_export` | the current document of the cluster (`ConfigService.Export`) and its revision: a base for `templatefile()` and for the import (§2.5) |

- Each data source returns the text `yaml`. The format is the format of plan 43; the data sources do not add fields.
- The data sources check the form locally (the names, the types, the duplicates). The full check is the check of the
  cluster (`ConfigService.Plan`, §2.4): the provider has no copy of the policy compiler.
- A Go test of the provider compares the attributes of each data source with the fields of the Go types of the
  document of plan 43. Thus a new field in plan 43 gives a failing test, not a silent gap.
- A user can also write the document directly (`file("network.yaml")`); the data sources are optional.

### 2.4 The resource `magrathea_configuration`

```hcl
resource "magrathea_configuration" "prod" {
  document = data.magrathea_document.prod.yaml
  timeouts { create = "24h"  update = "24h" }
}
```

One resource holds the full network document and becomes one change set. The attributes:

| Attribute | Kind | Content |
|-----------|------|---------|
| `document` | input | the network document (YAML) |
| `max_reproposals` | input, default 3 | how many times apply proposes again after a conflict (§2.6) |
| `canonical` | computed | the canonical form of the document (plan 43) |
| `base_revision` | computed | the revision of the plan |
| `risk_class` | computed | `low`, `medium`, `high` or `critical` (`Effects.risk_class`) |
| `effects` | computed | the lines of the review: `reachability_diff`, `changed_hosts`, `new_certificates`, `warnings` (`Effects`, plan 17) |
| `effects_hash` | computed | `Effects.effects_hash` |
| `change_set_id` | computed | the last change set of this resource |
| `revision` | computed | the revision that the approved change set made |

The phases of OpenTofu:

1. **Refresh (read).** The provider calls `ConfigService.Export` and puts the canonical document and the current
   revision into the state. A change in a Magrathea frontend thus shows as drift in `tofu plan` (option (a) of
   IDEA-0034). The provider compares canonical forms, so the order of keys or a comment is not a difference.
2. **Plan (modify plan).** The provider calls `ConfigService.Plan` with the document. The plan shows `risk_class`,
   `effects`, `base_revision` and `effects_hash` as values, for example "group:developers gets tcp/22 to 14 hosts,
   risk high". When the document has values that are unknown in the plan (for example the address of a VM of the
   same apply), the effects are "known after apply"; the human then sees them only in the Magrathea frontend.
   An error of the check (a wrong selector, a missing group) is an error of `tofu plan` with the text of the cluster.
3. **Apply (create, update).** The provider calls `ConfigService.Propose`. When the effects hash of the proposal is
   not the effects hash of the plan, the provider stops with "the effects changed after the plan; run tofu plan
   again" (the change set stays proposed until it expires; a frontend shows it). Else it waits (§2.6).
4. **Destroy.** `tofu destroy` and the removal of the resource remove it only from the state, with a warning. They
   make no change set. An empty network document is not a valid way to delete a network; plan 43 has the rules
   for deletions in the document.

Only one resource for each network. Two resources for the same network make change sets that conflict; the
documentation says it. The managed scopes of plan 43 (question 317) apply: a frontend refuses a direct change of an
object type that the document manages, except with break-glass.

### 2.5 Import

`tofu import magrathea_configuration.prod prod` (or an `import` block) reads the current document with `Export` and
puts it into the state. With `magrathea_export` or `magrathea config export` (plan 43), a team writes the first
document from the running network. The import makes no change set.

### 2.6 The wait for the approval (questions 70 and 319)

`Propose` returns the change set ID and its state (`ChangeSetState`, `proto/magrathea/api/v1/change.proto`). The
provider asks `ConfigService.GetProposal` again until the state is final, first after 5 seconds, then at most every
30 seconds (a backoff, so that the polls stay in the rate limit of the proposer):

| State | Action of the provider |
|-------|------------------------|
| `PROPOSED` | wait; the change set waits for the approvals of its risk class (plan 19) |
| `SIGNING` | wait; the change set is approved, and the voters sign the new manifest (plan 23) |
| `APPLIED` | done: the revision of `GetProposalResponse`, `change_set_id`; then a read (§2.4) |
| `REJECTED` | error "change set <id> was rejected"; the state of OpenTofu does not change |
| `EXPIRED` | error "change set <id> expired" (`ChangeSet.expires_ms`; default 7 days, plan 11) |
| `CONFLICT` | another change was applied first (the base revision is old). The approvals are invalid (question 70). The provider calls `Plan` and `Propose` again with the same document, at most `max_reproposals` times, and logs the new ID and the new effects. A human approves again. |

- The provider never approves, never rebases a change set of another author, and never signs an approval. The
  proposer token can not do it (question 318).
- Before the first wait, the provider writes the change set ID, the risk class and the text "approve it in a
  Magrathea frontend (magrathea change approve <id>)" into the log of OpenTofu. The frontends show the proposal in
  the list of waiting change sets with the origin `tofu: <workspace>`; the webhooks of release 0.33 notify.
- The timeout of OpenTofu (`timeouts`, default 1 hour, the documentation recommends a longer value) stops the wait
  with the error "change set <id> waits for an approval". The change set stays proposed. The next `tofu apply`
  finds it (§8: the same proposer, the same canonical document and the same base revision give the same change
  set) and waits again; it does not make a second proposal.
- A different change that a human approves first makes a conflict, and the next proposal needs a new approval. A
  team that runs `tofu apply` often while admins change the network in a frontend gets many approvals. The managed
  scopes (plan 43) reduce this; the documentation says it.

## 3. The module for the hosts (question 323)

### 3.1 The parts

The module is HCL in `tofu/modules/`. It has no Go code and no dependency of the provider. Each part makes only the
host configuration; the network configuration is the work of the provider (§2).

| Submodule | Content | Providers |
|-----------|---------|-----------|
| `server-node` | the cloud-init of a server node that joins a network: the binary, `magrathea install -server`, the request of the node, the declarative join of the node (§3.3) | `cloudinit` |
| `edge-host` | the cloud-init of the edge on a VM: the binary, `magrathea install -edge`, `/etc/magrathea/edge.yaml` from variables (TLS mode `acme` or `files`) | `cloudinit` |
| `edge-helm` | the Helm chart `contrib/helm/magrathea-edge` through `helm_release`: the values of the chart from variables, the image from the registry of the user | `helm` |
| `device` | the cloud-init of a device with the declarative join (`magrathea install -join-file`); the join file comes from a store of secrets at the boot (§3.4) | `cloudinit` |

- The submodules give the cloud-init text as an output. The VM itself comes from the provider of the cloud of the
  user. `tofu/examples/` has one example for each part for a cloud with a well-known provider; the examples are
  not tested (§6.3), and the documentation says it.
- The binary: the variables `magrathea_url` (the release tarball, or a mirror of it) and `magrathea_sha256` (from
  the `SHA256SUMS` of the release, after the check of its minisign signature by the admin). The cloud-init checks the
  hash before it extracts the binary. A wrong hash stops the installation.
- The chart: the release tarball has the chart (plan 32); the variable `chart_path` points to it. The chart makes
  the peer key of the replicas itself (ADR-0064); `edge-helm` does not set `peers.existingSecret`, so the key is
  not in the values and not in the state of OpenTofu. The image comes from the registry of the user (no public
  image, doc/admin/edge.md).
- The attachment of the edge to a network is a change set (`magrathea admin edge attach`), not a part of the module.
  The module gives the public URL of the edge as an output.

### 3.2 The secrets of the bootstrap

- **The module never has the root key** (ADR-0044). It has no variable for it. A new server node is a critical
  change and needs the offline root on the machine of an admin.
- The cloud-init can contain only values without a secret: the network fingerprint, the URL of a node, the public
  key of the root and other data that the root signed. They are in the state of OpenTofu; this is permitted.
- **Device join files** come from a store of secrets at the boot of the host, not from the state (§3.4).
- The first node of a network: `server-node` with `mode = "install-only"` installs the host and does not make the
  network. The admin runs `magrathea-server-init` through SSH, because `server init` waits for the signature of the
  offline root (doc/admin/server-nodes.md). The invitation `owner.mgjoin` stays on the node.

### 3.3 The join of a server node

The join of a server node has two steps (doc/admin/server-nodes.md): the node makes its keys and a request without a
secret; an admin adds the node with a critical change set and the offline root; then the node completes the join
with the network fingerprint. The module does these steps without a person on the host:

1. The cloud-init runs `magrathea-server-join prepare -name <name> -endpoint <host>`, and prints the request
   (`MGN1:` text) to the console of the VM (the cloud shows it, for example in "get console output").
2. The admin gets the request (the console, or `ssh <host> cat /var/lib/magrathea-server/join-request.mgnode`) and
   adds the node with `magrathea admin node add -root-detached` as before. Nothing in OpenTofu approves this.
3. A new unit `magrathea-server-join` (in `contrib/` and in `nix/module.nix`, the same as the declarative join of a
   device, `magrathea-agent-join`) runs `magrathea server join -fingerprint <hex> <url>` with
   `Restart=on-failure` and `RestartSec=30`, until the node is in the manifest. It starts only when
   `/etc/magrathea/server-join.env` exists and the node has no state. The cloud-init writes this file (the
   fingerprint and the URL: no secret).

Thus the module adds no new way to admit a node: the human step with the offline root stays. A pre-authorized
join (a bundle that the root signs before the VM exists) is open question 1 of §10.

### 3.4 The join file of a device

- The cloud-init of `device` contains a command, not the join file: the variable `join_file_command` (for example
  `vault kv get -field=join secret/magrathea/web1`, or the command of the secret store of the cloud with the role of
  the VM). At the boot, the command writes `/etc/magrathea/join.mgjoin` (root, 0600); then the unit
  `magrathea-agent-join` joins (plan 31). The cloud-init text, and thus the state, has only the command.
- The module refuses a join text in a variable: a validation rule refuses a value that starts with `MGJ1:`.
- The admin makes the token (a profile token, `magrathea admin token create -profile`) in Magrathea and puts the
  join file into the store; OpenTofu does not make tokens (§1).

## 4. Security

### 4.1 The rules

- **The identity of OpenTofu can only propose** (question 318). The proposer has no approval, no read of secrets and
  a rate limit (plan 43). Approvals never go through OpenTofu, as they never go through MCP (plan 11, plan 22).
- The approval binds to the effects (ADR-0027) that the compiler of the cluster calculates, not to the output of
  `tofu plan`. The plan is an information for the review of the pull request. The Magrathea review is the control.
- Each rebase makes all approvals invalid (question 70); the provider proposes again, and a human approves again.
- The trust anchor of the provider is the network fingerprint (§2.2), the same as for the CLI.
- No identities in OpenTofu: no users, devices, join tokens or root keys.

### 4.2 The state of OpenTofu

The document has no secrets (plan 43: only references). But the state has the full document: the topology, the
groups, the policy and the DNS names. An attacker who reads the state knows the network well. The documentation
says:

- Use the state encryption of OpenTofu (from version 1.7; client-side, with a key from a KMS or from a passphrase
  through `pbkdf2`). Encrypt also the plan files.
- Keep the state backend private, with access only for the people and the CI jobs that apply.
- Give the proposer token through `MAGRATHEA_PROPOSER_TOKEN` or an ephemeral variable, not a normal variable.

The VM test (§6.3) checks that an encrypted state has no group name in clear text.

### 4.3 The attackers (plan 39)

| Attacker | What changes | Controls | Stays |
|----------|--------------|----------|-------|
| A thief of the proposer token (a compromised CI job) | can propose change sets and read the document (`Export`) | no approval and no secrets (question 318); the rate limit; each proposal needs a human; the origin is shown; the token can be revoked | the attacker learns the topology; many proposals can tire the approvers |
| A5 (a user with a role) | a pull request can hide a change in a large document | the Magrathea review shows the effects, the risk class and the reachability diff, not the text of the pull request | a human who approves a proposal "because the pull request was reviewed" |
| A reader of the state or of a plan file | reads the topology | the state encryption; a private backend (§4.2) | an unencrypted state is a choice of the team |
| A6 (one compromised server node) | can give false effects to `tofu plan` | the approval binds to the effects that the nodes calculate at apply (ADR-0027, plan 16); the plan of OpenTofu is not the control | the review of the pull request can be wrong |
| A10 (the supply chain) | new Go modules (the plugin framework, gRPC, go-plugin), the `tofu` binary, the providers of the clouds and of Helm | a second module (ADR-0075): the `magrathea` binary does not have them; `go.sum`, `vendorHash`, `govulncheck` and the check `go-mod-tidy` also for the provider; an SBOM of the provider | the binary of the provider has many more dependencies than `magrathea`; the user selects the providers of the clouds |

Plan 39 gets a row in §4 ("Functions with their own risks") for the provider and the module.

### 4.4 Licenses

The plugin framework and its dependencies have the license MPL-2.0. MPL-2.0 is a license by file; the source of the
provider keeps "MIT OR Apache-2.0" (ADR-0029). The license check (plan 14) covers the provider module and permits
MPL-2.0 only for it. The SBOM of the provider lists the licenses.

## 5. Distribution

- Before the move to GitHub (ADR-0034): no registry. The release tarball has the zip files of the provider for each
  OS and architecture of the release (`terraform-provider-magrathea_<version>_<os>_<arch>.zip`) and the module
  (`tofu/modules/`), in `SHA256SUMS` with the minisign signature. The documentation shows the installation with a
  `filesystem_mirror` (the `.tofurc`), and `opentofu.withPlugins` with the flake.
- After the move: the provider and the module in the OpenTofu registry (`scm2342/magrathea`). The registry needs a
  signature of the provider with a GPG key (open question 2 of §10).

## 6. Tests

### 6.1 Go tests of the provider module

- The resource with a fake `ConfigService` and `ChangeService` (Connect handlers in the test): each state of §2.6,
  the conflict with a new proposal and the limit `max_reproposals`, the timeout, the effects changed after the plan,
  the canonical comparison of the refresh, the destroy without a change set, the import.
- The data sources: the YAML output (golden files), the refusal of two parts with the same key, the comparison of
  the attributes with the fields of the document types of plan 43.
- The provider refuses a configuration without `fingerprint` and a wrong TLS key (the tests of `internal/tlspin`
  give the keys).

### 6.2 Checks (in `check`)

- `go-test`, `golangci-lint`, `govulncheck` and `go-mod-tidy` also for `tofu/provider` (the same configuration, the
  same pinned vulnerability database).
- `tofu-provider-deps`: the main module has no module of the provider (`go list -m all` in the root has no
  `github.com/hashicorp/terraform-plugin-*` and no `github.com/hashicorp/go-plugin`), and the provider imports only
  the packages of §2.1 from the main module (`go list -deps`).
- `tofu-validate`: `tofu init -backend=false` and `tofu validate` of each submodule and each example, offline with
  the providers of nixpkgs (`opentofu.withPlugins`). The pinned nixpkgs has OpenTofu 1.11 and the providers
  `cloudinit`, `helm`, `kubernetes`, `null` and `local`.

### 6.3 VM tests

- `tofu-provider`: one server node, the device of the owner (the CLI for the approvals), a proposer token, and
  `tofu` from nixpkgs with the provider of the build (offline, no registry). The steps: `tofu plan` shows the risk
  class and the reachability diff; `tofu apply` waits, the owner approves in the CLI, apply ends with the revision;
  a second `tofu plan` shows no change; a change in the CLI shows as drift; a change that the owner applies during
  the wait gives a conflict, a new proposal and a new approval; a rejection stops apply with an error; a short
  timeout stops apply, and the next apply waits for the same change set; `tofu destroy` makes no change set; the
  proposer token can not approve (the API refuses it); the state with the encryption of OpenTofu has no group name
  in clear text. The test prints the output of `tofu` and the change sets (`magrathea change list`) into the log.
- `tofu-module`: the output of `server-node` and `device` as the NoCloud seed of the Debian 13 image of the VM tests
  of the packages (`nix/tests/lib/foreign.nix`, plan 42), the binary from an HTTP server of the test node. The
  server node prints its request, the test adds it (`admin node add`), and the unit `magrathea-server-join`
  completes the join (`node list`). The device gets its join file from a fake store of secrets (an HTTP server with
  a token) and joins; the state of OpenTofu has no `MGJ1:` text. The edge: `edge-helm` with `tofu apply` on k3s, as
  the VM test `edge-k3s` (the image of the build, the chart of the source), and the edge answers
  `/.well-known/magrathea`.
- Not tested: the examples of the clouds, Terraform, the OpenTofu registry. The documentation marks them.

## 7. Documentation

- `doc/admin/opentofu.md` (new): the provider (the installation before and after the registry, the configuration,
  the proposer token, the data sources, the resource, the wait and the timeouts, the conflicts and the new approvals,
  the import from a running network, the destroy), the state encryption and the private backend (§4.2), the module
  (each submodule, the variables, the join of a server node, the join file from a store of secrets), and what is not
  tested.
- `doc/admin/server-nodes.md`: the unit `magrathea-server-join` (§3.3).
- `doc/admin/edge.md`: `edge-helm` as a second way to use the chart.
- `doc/admin/` page of plan 43: a link to the provider as one more proposer.
- `README.md`: the status of the provider and of the module.

## 8. What this plan needs from plan 43

Plan 43 defines these points; this plan only uses them. If plan 43 does not have one, the step `a` of §9 adds it to
plan 43 before the code of the provider:

1. `ConfigService.Plan` returns the canonical document, the base revision and the `Effects` (as
   `PreviewChangeSetResponse`).
2. `ConfigService.Propose` returns the change set ID and its state, and is idempotent: the same proposer, the same
   canonical document and the same base revision give the change set that exists (§2.6).
3. `ConfigService.Export` returns the canonical document and its revision, without secrets.
4. The proposer can call `Export`, `Plan`, `Propose`, and `GetProposal` of its own change sets (plan 43 §4.2: not
   `ChangeService`, because its answer contains the sessions of the approvers).
5. The Go types of the document are in a package that needs only the standard library, protobuf and a YAML
   library, so that the test of §2.3 can import it. Else plan 43 publishes a JSON schema of the document, and the
   test uses it.

## 9. Steps

| Step | Release | Content | Tests |
|------|---------|---------|-------|
| a | not set | the points of §8 in plan 43 (after plan 43 is done) | the tests of plan 43 |
| b | not set | the module `tofu/provider`: `go.mod`, the build in the flake, `vendorHash` in `update-vendor-hash`, the checks of §6.2, ADR-0075 Accepted | `tofu-provider-deps`, `go-mod-tidy`, `govulncheck` |
| c | not set | the provider configuration, the resource (refresh, plan, apply, destroy, import), the wait of §2.6 | the Go tests of §6.1 |
| d | not set | the data sources | the golden files; the comparison with plan 43 |
| e | not set | the VM test `tofu-provider` | `tofu-provider` |
| f | not set | the unit `magrathea-server-join` (`contrib/`, `nix/module.nix`, `magrathea install -server`) | the VM test `cluster` with the unit |
| g | not set | the module: `server-node`, `edge-host`, `device`, `edge-helm`, the examples | `tofu-validate`; the VM test `tofu-module` |
| h | not set | the documentation (§7), plan 39 (§4.3), the license check (§4.4) | the review of the documentation |
| i | not set | the release: the zip files and the module in the tarball, `SHA256SUMS`, the SBOM of the provider | the check of the release tool |
| j | after the move to GitHub | the OpenTofu registry (§5) | by hand |

The steps go in the order of the table. Step a needs plan 43; the steps f and g need only the existing commands and
can go first. Before the release, a security round (the skill `security-round`), as for each release.

## 10. Open questions

The questions go into plan 06 with the next batch:

1. **A pre-authorized join of a server node.** The module (§3.3) keeps the human step: an admin adds each new node
   with the offline root after the VM made its request. A pre-authorized join would let the root sign a bundle before
   the VM exists (for example "one node with the name n4, until a date"), so that the VM joins without a person.
   This is a new way to admit a node (a critical change without the key of the node in the approval).
   Recommendation: not in this plan; keep the human step, and write an idea for a later time.
2. **The signature for the OpenTofu registry.** The registry verifies a provider with a GPG key. Magrathea signs its
   releases only with minisign (`release/minisign.pub`). Options: a new GPG key only for the provider (one more key
   to keep safe), or no registry (only the tarball and a `filesystem_mirror`). Recommendation: no registry before
   the move to GitHub; at the move, a GPG key only for the provider, kept offline as the minisign key, and the
   release tool signs with both.

## 11. Related

- Questions 70, 318, 319, 323 to 325; ADR-0002, ADR-0004, ADR-0021, ADR-0027, ADR-0029, ADR-0034, ADR-0044,
  ADR-0048, ADR-0054, ADR-0064, ADR-0075.
- Plans 11, 16, 19, 22, 23, 31, 32, 39, 42, 43.
- IDEA-0036 (this plan), IDEA-0034 (plan 43), IDEA-0005 (server nodes in Kubernetes: the module deploys only the
  edge on Kubernetes).
