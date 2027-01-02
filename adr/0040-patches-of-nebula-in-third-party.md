# ADR-0040: Patches of Nebula in third_party

- Status: Accepted (in part superseded by ADR-0107)
- Date: 2026-11-27

## Context

Magrathea uses Nebula 1.12.0 without changes: as a Go module for `magrathea nebula` and the Android core, and as
the pinned `nebula` binary (`nix/nebula.nix`). The VM test `embedded-pki-reload` failed one time in `check` (H2:
"removed firewall rule does not stop a running flow").

The cause is a flaw in the conntrack of Nebula (`firewall.go`, `inConns`). After a firewall reload, Nebula checks
a conntrack entry against the new rules at the next packet of the flow. The check uses the direction of the packet
that made the entry. If the check fails, Nebula deletes the entry. When that next packet goes in the other
direction (the reply of a ping, or data that a TCP server sends), Nebula then checks the packet against the rules of
its own direction, for example the outbound rule `any`, and makes a new entry for the flow. The flow continues, and
the new entry also lets in the packets that the removed rule allowed.

- A ping flow continues only when the reload comes between a request and its reply: thus the failure was rare.
- A TCP flow in which the server sends continues always: the new VM subtest H2b fails at each run with upstream
  Nebula.
- Upstream `master` has the same code (2026-11-27).

Security has the first priority (ADR-0002). A firewall policy that the admin restricts must stop the flows that it
no longer allows (plans/spikes/pki-reload.md).

## Decision

- Magrathea builds Nebula with its own patches. The repository has only the patches
  (`third_party/patches/nebula`), not a copy of Nebula.
- Nix makes the patched source: the upstream release (`fetchFromGitHub` with a hash) with the patches applied
  (`nebula.src` in `nix/nebula.nix`). The pinned `nebula` binary comes from it.
- `go.mod` replaces Nebula with `./third_party/nebula`, a link to the patched source that git ignores. The devshell
  and the Nix builds make the link; the build without Nix (`android/build-core.sh`) downloads the module, compares
  its hash with `third_party/nebula.sum` and applies the patches. Thus, `magrathea nebula`, the Android core and the
  pinned binary have the same code, and a build without the patched source fails (it does not use upstream Nebula
  silently).
- The check `nebula-patches` builds the patched source and runs the tests of the patches.
- Patch 0001 (`conntrack-denied`): a conntrack entry that fails the new rules stays, marked denied. It drops the
  packets of the flow in both directions, and the packets of the flow keep it until it expires (the conntrack
  timeouts). A later rule set that allows the flow again clears the mark.
- Each patch is small and has a test that fails without it. When upstream has the fix, we remove the patch.
- We report the flaw to upstream only after the review by the user (question 130).

## Consequences

- A restricted firewall policy stops the running flows that it no longer allows, in both directions.
- While a denied entry is in the conntrack, a new flow with the same tuple (addresses, protocol, ports or ICMP
  identifier) is blocked too. For a ping with a new identifier or a TCP connection with a new source port this has
  no effect. The entry expires after the conntrack timeout without packets (`firewall.conntrack`, default 12 min
  for TCP, 3 min for UDP, 10 min for others).
  (Note of 2027-01-02: a denied TCP entry now stays for 24 hours after its last packet, because a packet of the host
  itself after the expiry started the flow again; `third_party/README.md`, "The lifetime of a denied entry".)
- The per-routine conntrack cache (`firewall.conntrack.routine_cache_timeout`, on by default only with more than
  one routine) can let packets of a flow pass for up to one cache interval after a reload. The patch does not change
  this.
- We maintain the patches for each Nebula upgrade (`third_party/README.md`).
- A Go build outside the devshell needs the link `third_party/nebula` first (the devshell or
  `android/build-core.sh` makes it).
- The spikes in `spikes/` use upstream Nebula (separate Go modules; not part of Magrathea).

## Related ideas

- IDEA-0045 (the packet loss to the exit node): a probe with the test packets of Nebula needs a patch that adds a
  function. This ADR has only patches that fix a bug and go away with an upstream fix; such a patch needs a new
  decision.
- IDEA-0050 (WireGuard clients through a bridge): no change; the spike wireguard-bridge showed that the idea needs
  no patch of Nebula.
- IDEA-0057 (an SDK for applications): more difficult; Go ignores `replace` in a dependency, so a Go SDK gets
  Nebula without the patches of this ADR.
- IDEA-0059 (a faster first connect): item 2 can need a patch of Nebula.
- IDEA-0083 (a Go package for an instance of a workload class): this ADR makes it more difficult; a program that
  imports the package gets Nebula without the patches.
