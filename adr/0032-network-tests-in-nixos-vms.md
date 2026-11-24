# ADR-0032: Network tests in NixOS VMs

- Status: Accepted
- Date: 2026-11-22

## Context

Magrathea tests need network namespaces, TUN devices, routes and more than one host. These need root or user
namespaces. Developers and CI can have them. An AI agent in a sandbox (for example, nono) cannot have them
without a weaker sandbox: user namespaces need write access to `/proc`, and the sandbox cannot give this only for
the processes of the test.

The Nix daemon runs outside the sandbox. It has the features `kvm` and `nixos-test`. A test (2026-11-22) showed
that a NixOS VM test with network namespaces, veth pairs and `/dev/net/tun` runs from a sandboxed session in
approximately 40 seconds.

## Decision

- All tests that need root, namespaces, TUN or more than one host run in NixOS VM tests.
- The fast integration harness runs network namespaces inside **one** VM. The system tests use more than one VM.
- No test needs root on the host. We do not weaken the sandbox of agents for tests.
- The test levels and the tests for each phase are in `plans/14-testing.md`.

## Consequences

- Developers, CI and agents run the same tests with the same commands.
- A VM test has a start time (some seconds). Unit tests stay on the host.
- In a sandbox, no interactive test cluster is available. The test log is the only output. Tests must print
  enough diagnostic data.
- The roadmap item "N network namespaces" in Phase 1 runs inside a VM.

## Related ideas

- IDEA-0006 (Kubernetes network integration): makes it easier. A test can start a small Kubernetes cluster (for
  example, k3s) in a VM.
- IDEA-0007 (measured boot and attestation): makes it easier. NixOS VM tests can use a software TPM (swtpm).
- IDEA-0010 (devshell command run-cluster with MCP): uses the same NixOS VMs or network namespaces.
