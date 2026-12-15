# ADR-0087: OpenBSD and FreeBSD tests in VMs from images that Nix makes

- Status: Accepted (2026-12-15, after part 2 of the spike bsd-vm: level B on both systems)
- Date: 2026-12-15

## Context

OpenBSD and FreeBSD as devices (plan 57) need tests on the systems: the rc.d service, the TUN device of Nebula, the
peer credentials, DNS with `unbound`, the pf rules of a hook. The NixOS VM tests (ADR-0032) start only NixOS. The
Nix daemon has the feature `kvm`, so a derivation can start QEMU with another system.

The alternatives:

- A BSD host that a person keeps: its state changes with each test, and an agent can not make it again.
- Cross-compiled binaries without a run: they show that the code compiles, not that it operates.
- Hosted runners: GitHub has no BSD runners; the BSD actions start a VM in a Linux runner, which is the same as this
  decision, but only after a push.

Unlike Windows (ADR-0082), both systems are free software: the images have no license problem.

## Decision

- A derivation for each system prepares an image without a person and without a network: OpenBSD from its
  installation image with `install.conf`, FreeBSD from its official VM image with a first-boot script. The inputs
  have a fixed hash. Nix keeps the image as the cache.
- Each test run starts the VM from a new copy-on-write layer on the image. Level A runs the test binaries in the VM;
  level B runs a test network with a NixOS server node (plan 57 §7).
- The levels are not in `check` at first; `check-bsd` runs them (level A and level B). A later decision can move them
  into `check`.
- The spike of plan 57 step b confirms the decision (the installation in the Nix sandbox, the time, the size). Until
  then this ADR is Proposed.

## Consequences

- An agent in the sandbox can run all levels without help of the owner.
- A new release of a system is a change of a hash.
- The images can go to another store (no license problem), so `check-remote` can run them later.
- One VM needs approximately 1 GB of memory.
- No attacker of plan 39 changes: the images are only a test environment.

## Related ideas

None.
