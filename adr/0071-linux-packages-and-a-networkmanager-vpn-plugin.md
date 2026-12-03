# ADR-0071: Linux packages for end users and a NetworkManager VPN plugin

- Status: Proposed
- Date: 2026-12-03

## Context

A Linux user must use a terminal and `sudo magrathea install` or `sudo magrathea up` today (plan 09: the packages
were planned for Phase 8). The owner wants an installation through the package manager or the software center, and
the network in the network menu of GNOME and KDE (2026-12-02, plan 05). The binary is pure Go (ADR-0004); the agent
controls Nebula only through its control socket (ADR-0009); the keys of a device are in systemd credentials
(ADR-0062); polkit decides the calls of the agent socket (ADR-0069). Questions 301 to 305, plan 42.

## Decision

- Packages: `magrathea` (the full binary; deb, rpm) and `magrathea-agent` (the minimal build, ADR-0067; deb, rpm,
  apk). Tested distributions: Debian 13, Ubuntu 24.04, Fedora 43 and Alpine (only `magrathea-agent`). nfpm in Nix
  builds them; they go into the signed release. Each distribution has a VM test that boots its image.
- The packages use the files of `contrib/` and do the steps of `magrathea install`, with the same key protection and
  polkit rules. A host with an installation of `magrathea install` refuses the package.
- Alpine (OpenRC): the agent runs Nebula as its child (ADR-0009, without a service manager); the device keys are plain
  files. This is a conflict of ease of use and security (ADR-0002); the owner accepted it, and the documentation says
  it.
- Only the bundled, patched Nebula (question 305).
- A NetworkManager VPN plugin in pure Go, without an editor: a client of the agent socket that connects and
  disconnects (ADR-0066). Nebula keeps its TUN, routes and DNS. A spike checks the open points first (plan 42 §3.2).

## Consequences

- A user without a terminal can install and join (the tray, the guided onboarding of release 0.32, polkit).
- More build outputs and four VM tests with foreign images (about 1.5 GB in the Nix store).
- Alpine devices report `key_protection: none`.
- The settings of the connection are not editable in the editor of NetworkManager; they come from Magrathea.
- The software center and the network menu are tested by hand (plan 14).

## Related ideas

- IDEA-0030 (a graphical first start): the packages make the step of `pkexec` unnecessary on the tested
  distributions; the idea stays for the tarball.
- IDEA-0032 (the TPM seal without systemd): the fix of the conflict on Alpine.
- IDEA-0033 (the external mode): not part of this ADR.
