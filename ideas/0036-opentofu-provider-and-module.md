# IDEA-0036: An OpenTofu provider and an OpenTofu module

- Status: Promoted to plan 45 / ADR-0075 (2026-12-04; no release set)
- Date: 2026-12-04
- Related ADRs: ADR-0021 (all changes go through change sets), ADR-0027 (the approval binds to the effects),
  ADR-0004 (one Go module, one binary), ADR-0033 (private development, then GitHub), ADR-0044 (the offline root),
  ADR-0054 (the edge), ADR-0002

## Idea

Make Magrathea usable from [OpenTofu](https://opentofu.org). The rule is the same as for NixOS (IDEA-0034):
OpenTofu describes and proposes; it never approves.

There are two different parts:

| Part | OpenTofu term | Layer (IDEA-0034) | Opinion |
|------|---------------|-------------------|---------|
| The network configuration (policy, groups, DNS, routes, settings) | a **provider** (a Go plugin) | network configuration | Possible, with the design below. |
| The deployment of server nodes and the edge in a cloud | a **module** (HCL: VMs, cloud-init, `magrathea install`, the Helm chart) | host configuration | Easy; the secrets of the bootstrap need care. |

### The provider

The model of OpenTofu is different from the model of Magrathea. OpenTofu applies each resource directly, often in
parallel. Magrathea needs a change set and the approval of a human in a Magrathea UI (plan 11). Thus:

1. **No small resources that write.** A resource such as `magrathea_dns_record` that writes alone makes one change
   set and one approval for each resource. The protocol of the providers can not put them together. Instead:
   - **data sources** make the document (as `aws_iam_policy_document`): `magrathea_policy`, `magrathea_dns_zone`
     and others;
   - **one resource** `magrathea_configuration` contains the full canonical document of IDEA-0034 and becomes one
     change set.

   Thus OpenTofu is one more generator and proposer, the same as Nix.
2. **`tofu plan` shows the view of Magrathea.** The provider calls `PreviewChangeSet` in the plan and shows the
   effects and the risk class as values (for example "group:developers gets tcp/22 to 14 hosts, risk high"). The
   refresh reads the current revision; thus the plan shows changes from a UI as drift (option (a) of IDEA-0034).
3. **`tofu apply` waits for the approval.** The resource sends the proposal and asks again until it is approved,
   rejected or expired (the timeouts of OpenTofu). When a different change is applied first, the approvals become
   invalid (question 70). The provider can propose again, but a human must approve again. The other option ("apply
   returns at once") gives a plan with a difference until the approval. This is confusing; do not use it.

### Security

- **The identity of the provider can only propose** (question 2 of IDEA-0034). Approvals never go through
  OpenTofu, as they never go through MCP (plan 11).
- **The state of OpenTofu.** IDEA-0034 keeps secrets out of the document (only references). But the state contains
  the topology and the groups. Use the state encryption of OpenTofu (from version 1.7, client-side, for example
  with a key from a KMS or from a passphrase), and keep the state backend private. Write this in the documentation.
- **The module never has the root key.** A new server node is a critical change and needs the offline root
  (ADR-0044). A cloud-init with a join bundle that the root signed is permitted; the root key in a variable of
  OpenTofu is not permitted. Devices join with the declarative join (`joinFile`); the join file comes from a store
  of secrets, not from the state of OpenTofu.
- **No identities**: no users, devices or tokens in OpenTofu. Users come through SCIM (plan 32).

### Effort and order

1. The provider needs IDEA-0034 first: the canonical format, and `plan` and `propose` in the API. Then the
   provider is a thin layer on the generated Connect client (`gen/`).
2. The simplest first step needs no provider: OpenTofu writes the document (`local_file`), and
   `magrathea config plan` or `magrathea config propose` uses it. This gives most of the value; only the output of
   `tofu plan` is less good.
3. The provider is in a **separate Go module or repository**. The plugin framework has many dependencies; the
   `magrathea` binary must not have them (ADR-0004, the supply chain, `govulncheck`). Publish it in the OpenTofu
   registry after the move to GitHub (ADR-0033).
4. The module for the hosts is cheap and independent of the provider. The edge has a Helm chart (plan 32) for
   `helm_release`; server nodes need VMs, cloud-init and `magrathea install`.

## Reason

Many teams manage their infrastructure with OpenTofu (or Terraform). They want to keep the configuration of the
network in the same repository and review it in the same pull request as the hosts.

## Notes

- The protocol of the providers is the same in Terraform. The provider can also work with Terraform, but the
  documentation and the tests use OpenTofu. The state encryption is a function of OpenTofu only.
- Open questions for the owner:
  1. The goal: the network configuration (the provider), the deployment of server nodes and the edge (the module),
     or both?
  2. The first version: the way with `local_file` and `magrathea config`, or a provider at once?
  3. A separate repository for the provider, or a separate Go module in this repository (as `spikes/`)?
