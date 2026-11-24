# Spike: resolved

- Date: 2026-11-24
- Nebula version: 1.12.0; systemd 260 (nixpkgs `nixos-26.05`)
- Test: `nix/tests/spike-resolved.nix` (check `spike-resolved`)

## Question

Can systemd-resolved send the queries of the overlay zone to a stub resolver on the Nebula interface, and which
privilege must the process have that sets the link DNS (plan 21, questions 86 and 87)?

## Method

One VM with systemd-resolved and systemd-networkd. Nebula (lighthouse) makes the tun device `mg0` with
`10.87.0.1/16`. `dnsmasq` stands in for the stub resolver of the agent and answers `x.home.internal`. The test sets
the link DNS with `resolvectl dns mg0 …` and `resolvectl domain mg0 ~home.internal`, and queries with
`resolvectl query` and `getent ahosts`.

## Result

| Check | Result |
|-------|--------|
| R1 link server on the own overlay address, port 53 | works (`resolvectl query` and `getent`) |
| R2 link server `127.0.0.1:5353` and `10.87.0.1:5353` | both work |
| R3 queries for other names at the link server (`~home.internal` only) | 0: split DNS operates |
| R4 `resolvectl` as a user with only `CAP_NET_ADMIN` | **refused**: "Access denied" (also without the capability) |
| R7 a polkit rule for one system user (set-dns-servers, set-domains, revert) | works without root; other actions (LLMNR) stay refused |
| R7 the same user on `eth0` (managed by systemd-networkd) | refused: resolved wants interactive authentication |
| R5 link DNS after a restart of Nebula (a new tun device) | lost; it must be set again after each start |
| R6 `resolvectl revert mg0` | removes the link DNS; the zone does not resolve |

resolved permits link changes only for root or with a polkit authorization; a capability is not enough.

## Decision

- Question 86, again: a polkit rule for the user `magrathea-nebula` (the user of `magrathea nebula`), only for the
  actions `org.freedesktop.resolve1.set-dns-servers`, `set-domains` and `revert`. The agent (user `magrathea`)
  gets nothing. Without polkit, DNS is off and `magrathea status` says why. In `magrathea up`, the root parent
  process sets the link DNS.
- `magrathea nebula` sets the link DNS after each start of the interface (R5), and after each reload.
- Question 87 stays: the stub listens on the overlay addresses, port 53 (a high port on 127.0.0.1 also works,
  but a local user could bind it first).

## Effect on ADRs and ideas

None. Plan 21 and question 86 are updated.
