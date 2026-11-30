# Spike: CEL for the identity rules (S7-4)

- Date: 2026-11-30
- Nebula version: 1.12.0 (the certificate library); cel-go v0.33.4 (`cel.dev/cel-go`)
- Test: manual, `spikes/cel` (`go run ./celcheck`, `go run ./certsize`, the size programs): a library and size
  question, no network

## Question

Is CEL usable for the identity rules of plan 32 (§7.3, ADR-0055): does the type check refuse wrong rules before the
change set, is a missing claim an error, is the evaluation deterministic, does a cost limit stop an expensive rule,
how much larger does the binary get, and how many groups fit into a Nebula certificate?

## Method

- `celcheck`: an environment with the declared claims as qualified variables (`claims.email: string`,
  `claims.groups: list(string)`, …) and, for a comparison, an untyped map `raw: map(string, dyn)`. Compile rules
  (correct ones, a type error, an undeclared claim, mixed types, time functions); evaluate with a missing claim;
  evaluate three rules 1000 times and compare; evaluate an n² rule over 2000 groups with the cost limits 0, 10⁴ and
  10⁶, and ask for the static estimate of its cost.
- Size: stripped static binaries (`-trimpath -ldflags="-s -w"`, no cgo) with protobuf (as Magrathea has it), without
  and with a minimal CEL program.
- `certsize`: Nebula v2 certificates with two networks and N groups of the length L, signed by a CA; the length of
  the marshalled certificate. The receive buffer of Nebula (`third_party/nebula/interface.go`).

## Result

- **Type check**: works with qualified variables. Refused before the evaluation: `claims.department == 1` (no
  overload for string and int), `claims.unknown == "x"` (undeclared reference), `cond ? 1 : "x"`. Accepted:
  `"eng" in claims.groups`, `claims.email.endsWith(…)`, `claims.groups.filter(g, g.startsWith("vpn-"))`
  (type `list(string)`). The time functions `timestamp()` and `duration()` exist, but only for constant values: CEL
  has no "now", so the result does not depend on the clock.
- **A missing claim** is an error, not `false`: `no such attribute(s): claims.groups` (typed), `no such key: groups`
  (map). Also for a negated rule (`!("blocked" in claims.groups)`): an error, never `true`.
- **Determinism**: a list keeps its order: `filter` over `claims.groups` gave the same result in 1000 evaluations. A
  comprehension over a **map** gives the keys in a random order: `raw.map(k, k)` and `raw.filter(…)` differed
  within 1000 evaluations (the order of a Go map).
- **Cost limit**: the n² rule over 2000 groups was stopped with the limits 10⁴ and 10⁶ (`actual cost limit
  exceeded`); without a limit it ran. The static estimate of a rule over a list of an unknown length is unbounded
  (`Max: 2⁶⁴-1`): a size limit of the inputs is necessary for an estimate.
- **Size**: with protobuf 5.05 MB, with protobuf and CEL 11.80 MB: CEL adds about **6.7 MB** (antlr, the CEL
  packages, genproto). The stripped Magrathea binary has 48.6 MB: about +14 %. ADR-0055 assumed about 1 MB.
- **Nebula certificate**: no limit in the library (128 groups of 63 characters: 8534 bytes, signed). The size with
  two networks, by groups (N) and length (L):

  | N \ L | 16 | 32 | 63 |
  |-------|----|----|----|
  | 8 | 356 | 486 | 734 |
  | 16 | 502 | 758 | 1254 |
  | 32 | 790 | 1302 | 2294 |
  | 64 | 1366 | 2390 | 4374 |

  The certificate goes into the handshake, one UDP packet. Nebula reads packets into a buffer of 9001 bytes: a
  handshake above it fails. Above about 1100 bytes of certificate the packet is larger than 1280 bytes (the minimum
  MTU of IPv6) and is fragmented on many paths; some NATs and firewalls drop fragments.

## Decision

Proposals for the batch of questions of release 0.21 (the user decides):

- CEL stays usable. The type check, the error for a missing claim and the cost limit work as plan 32 needs them.
- Only typed claims (`string`, `bool`, `int`, `list(string)`); no `map` and no `dyn` in `keep`. Each list result
  (`give groups from`) is sorted and without duplicates. Then each evaluation is deterministic (also when the
  result goes into the state from one node only).
- A cost limit for each evaluation (proposal: 10⁵), and limits of the inputs (at most 256 values in a list claim,
  at most 256 bytes in a string claim) for a static estimate before the change set.
- The size: +6.7 MB is the cost. Only the server nodes evaluate rules; a build tag can keep CEL out of a binary
  without the server (the MIPS targets have no server already), but the one Linux binary has both roles
  (ADR-0004). An own small language would save the size and cost more work and more bugs (plan 32, §7.3).
- The groups: a limit by the **size of the certificate**, not only by the number: the server refuses a certificate
  above 1100 bytes (an error for the user and an alert); `oidc.max_idp_groups` default 16 (not 32), and a
  warning in the review when an IdP-managed group name is longer than 32 characters.

## Effect on ADRs and ideas

- ADR-0055 (Accepted): its consequence "a new dependency (about 1 MB)" is wrong: about 6.7 MB. The decision does not
  change; plan 32 records the size. If the user selects another language, a new ADR supersedes ADR-0055.
- Plan 32 §7.5: the default of `oidc.max_idp_groups` and the limit by size, after the decision.
