# ADR-0065: One guided onboarding engine for all frontends; the agent in the mode "not joined"; the right to join

- Status: Accepted
- Date: 2026-12-02

## Context

A device can join in seven ways: a token, a join file, the `MGJ1:` text, a join link, a domain, OIDC (loopback,
device grant, web through the edge) and an access request. On Linux, all of them are flags of `magrathea up` and
`magrathea join` (releases 0.21 and 0.22); the TUI, the web GUI and the tray need a joined agent, and the join needs
root or the user `magrathea`. The Android app knows only the join file, the `MGJ1:` text and a pasted join link. A
user must know the method before the client can help. Each frontend that implements the methods again also
implements its checks again (the confirmation of the fingerprint, plan 32 §5.1 and §5.5). The owner decided the
design of plan 40 on 2026-12-02 (questions 270 to 276).

## Decision

- **One engine.** A new package `internal/onboard` is the state machine of the guided onboarding: input, resolve,
  select the network, confirm, method, wait, result, connect (plan 40 §3.1). The CLI, the TUI, the web GUI, the tray
  and the Android core (`mobile/`) only show its steps and give the answers of the user. The engine has no I/O of its
  own; it never enrolls without the confirmation of the user, and the confirmation always shows the fingerprint and
  whether it is verified.
- **The agent in the mode "not joined".** On Linux, the agent unit also runs before the join: no Nebula, no state,
  only the local socket with a new service `Onboard`. The agent makes the keys and runs the engine; the frontends of
  the user connect to it. The declarative join stays as it is.
- **The right to join.** With the installation (systemd, NixOS): the members of the group `magrathea-users`, the
  group that can already use the agent socket. With `magrathea up` (no installation): the user who called `sudo`;
  the agent runs as this user, and its socket (mode 0700) is only for this user.
- `magrathea join` and `magrathea up` without an argument start the guided flow; the flags stay for scripts.

## Consequences

- One implementation of the methods and of the checks for all frontends; one test of the engine covers them. The
  next platforms of Phase 8 use the engine for their onboarding.
- A member of `magrathea-users` can join the host to a network without root. This extends the trust in the group:
  the admin of the host gives the group only to users who may do this (`doc/admin/devices.md` says it).
- The agent runs before the join: a process with a socket on hosts that did not join yet.
- Android gets the domain, OIDC and the access request in release 0.32 (plan 40 §3.3, §3.4), without App Links.

## Related ideas

- IDEA-0022 (Android App Links, "Continue in app", the invitation link without a token, passkeys and push): App Links
  and "Continue in app" stay in the idea (question 274); the OIDC login on Android operates without them (plan 40
  §3.3). The invitation link without a token (`/n/<network>/j`) and its QR code move into plan 40 §3.5.
