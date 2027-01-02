# ADR-0075: The OpenTofu provider as a second Go module in this repository

- Status: Proposed
- Date: 2026-12-04

## Context

The owner decided an OpenTofu provider for the network configuration (questions 323 to 325, plan 45). The provider
is a plugin of OpenTofu: a separate binary (`terraform-provider-magrathea`) that OpenTofu starts and that speaks the
plugin protocol (gRPC). The plugin framework (`terraform-plugin-framework`, `terraform-plugin-go`, `go-plugin`) has
many dependencies: gRPC, the HashiCorp libraries and their licenses (MPL-2.0).

ADR-0004 decided Go for Magrathea, and its consequence "one binary for server, lighthouse and agent". AGENTS.md
states it as "one module `github.com/scm2342/magrathea`, one `magrathea` binary" (ADR-0004, ADR-0034). A provider
in the main module would put the dependencies of the plugin framework into the `go.mod` of the `magrathea` binary:
into `govulncheck`, the check `go-mod-tidy`, the SBOM, the review of new dependencies, and the attack surface of the
supply chain (A10 of plan 39). A provider in a separate repository would need a copy of the generated Connect client
(`gen/`) and could use code of a different version than the cluster.

## Decision

- The provider is a **second Go module in this repository**: `github.com/scm2342/magrathea/tofu/provider` in
  `tofu/provider/`, with its own `go.mod`, `go.sum` and `vendorHash`. Its `go.mod` requires the main module with a
  `replace` to `../..`: it always uses the code of the same commit.
- The provider imports only the generated code in `gen/` and a fixed list of packages of the client side that need
  only the standard library, protobuf and `gen/` (plan 45 §2.1: `internal/apiclient`, `internal/sign`,
  `internal/tlspin`, `internal/manifest`). A check (`tofu-provider-deps`) keeps this list, and checks that the main
  module has no module of the plugin framework.
- The flake builds and tests the provider (`buildGoModule` with `modRoot`); `go-test`, `golangci-lint`,
  `govulncheck` and `go-mod-tidy` run for both modules; `update-vendor-hash` updates both hashes.
- The provider has the same version and the same release as `magrathea`. It is not a part of the `magrathea`
  binary, and `magrathea` never starts it.

This changes one point of ADR-0004 (as AGENTS.md states it): "one Go module, one binary" is now
"one Go module and one binary for Magrathea itself, plus the OpenTofu provider as a second module and a second
binary". The rest of ADR-0004 does not change: the language stays Go, and the server, the agent, the TUI and the
mobile core stay in the main module and in the one `magrathea` binary. ADR-0004 stays Accepted; this ADR is the
recorded exception. Other second modules need their own ADR.

## Consequences

- The `magrathea` binary, its SBOM and its `govulncheck` result do not change because of the provider.
- The provider and the cluster use the same generated code; a change of `proto/` is a change of both in one commit.
- Two `vendorHash` values, two module lists and two results of `govulncheck` to keep. A vulnerability in the plugin
  framework is a finding of the provider only.
- The provider binary has many more dependencies than `magrathea`. Its SBOM lists them; the license check permits
  MPL-2.0 only for this module (ADR-0029 stays the license of the source of Magrathea).
- The Go rule for `internal/` permits the import, because the path of the provider starts with the path of the main
  module. A package in the list of the provider that gets a heavy dependency fails the check `tofu-provider-deps`;
  then the code moves to a package with fewer dependencies.
- The main module requires Nebula with a `replace` to `third_party/nebula`. A `replace` of a dependency has no
  effect in the provider module. The provider does not import Nebula; its module graph only needs the `go.mod` of
  the Nebula release that the main module requires. Step b of plan 45 checks this first.
- Attackers of plan 39: A10 (the supply chain) gets a second, larger dependency set, but only for the users of the
  provider; plan 39 §4 gets a row for the provider (plan 45 §4.3). The controls of A4 and A5 do not change: the
  provider authenticates as a proposer (question 318) and can not approve.
- Follow-up: plan 45 step b (the module, the build, the checks); AGENTS.md (the layout and the rule "one module")
  and plan 09 (build and distribution) name the second module when this ADR is accepted.

## Related ideas

- IDEA-0036 (an OpenTofu provider and module): this ADR makes the provider possible without the dependencies in
  the `magrathea` binary. Plan 45 is its design.
- IDEA-0034 (the declarative configuration, plan 43): no change; the provider uses the API of plan 43.
- IDEA-0029 (minimal builds): no change; it is a second build of the same module with build tags, not a second
  module.
- IDEA-0039 (a join of a server node that the root authorized before): the module of plan 45 keeps the human step;
  the idea stays for a later time (question 335).
- IDEA-0057 (an SDK for applications): easier; a Go SDK is a second Go module with a public package, as the
  provider.
- IDEA-0083 (a Go package for an instance of a workload class): no effect; the idea proposes the main module.
