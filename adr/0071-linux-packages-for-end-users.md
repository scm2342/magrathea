# ADR-0071: Linux packages for end users

- Status: Accepted; the process model of Alpine ("the agent runs Nebula as its child") is replaced by the decision
  of question 310 (2026-12-03): the root supervisor `magrathea service` (plan 42 §2.4; SR-2026-12-04, S-107)
- Date: 2026-12-03

## Context

A Linux user must use a terminal and `sudo magrathea install` or `sudo magrathea up` today (plan 09: the packages
were planned for Phase 8). The owner wants an installation through the package manager or the software center
(2026-12-02, plan 05). The binary is pure Go (ADR-0004); the agent controls Nebula only through its control socket
(ADR-0009); the keys of a device are in systemd credentials (ADR-0062); polkit decides the calls of the agent socket
(ADR-0069). Questions 301 to 308, plan 42. The NetworkManager VPN plugin of plan 42 gets its own ADR after its spike
(question 309).

## Decision

- Packages: `magrathea` (the full binary; deb, rpm) and `magrathea-agent` (the minimal build, ADR-0067; deb, rpm,
  apk). Tested distributions: Debian 13, Ubuntu 24.04, Fedora 43 and Alpine (only `magrathea-agent`). nfpm in Nix
  builds them. Each distribution has a VM test that boots its image.
- The signature (question 307): the packages are files of the signed release; the minisign signature of
  `SHA256SUMS` covers them, as the tarballs. The packages have no signature of their own and no new key. On Alpine
  the user verifies `SHA256SUMS` and installs with `apk add --allow-untrusted`; the documentation says why. The
  hosted repositories sign their metadata later (question 303).
- The packages use the files of `contrib/` and do the steps of `magrathea install`, with the same key protection and
  polkit rules. A host with an installation of `magrathea install` refuses the package.
- An update of a package restarts the running units (S-31), also Nebula: the tunnels stop for a short time.
- The removal stops the units and keeps the state. `apt purge` (Debian, Ubuntu) also deletes the state
  (`/var/lib/magrathea`), as `magrathea uninstall -purge` (question 308); rpm and apk have no purge. The documentation
  and a message at the removal say: `magrathea forget` first, else the device stays valid in the network until an
  admin revokes it.
- The packages refuse the self-update from the cluster; the package manager updates them (plan 09).
- Alpine (OpenRC): the agent runs Nebula as its child (ADR-0009, without a service manager); the device keys are plain
  files. This is a conflict of ease of use and security (ADR-0002); the owner accepted it, and the documentation says
  it.
- Only the bundled, patched Nebula (question 305).

## Consequences

- A user without a terminal can install and join (the tray, the guided onboarding of release 0.32, polkit).
- More build outputs and four VM tests with foreign images (about 1.5 GB in the Nix store).
- The integrity of a package depends on the check of `SHA256SUMS` by the user, until the hosted repositories exist;
  an Alpine user must use `--allow-untrusted`.
- Alpine devices report `key_protection: none`.
- The software center is tested by hand (plan 14).

## Related ideas

- IDEA-0030 (a graphical first start): the packages make the step of `pkexec` unnecessary on the tested
  distributions; the idea stays for the tarball.
- IDEA-0032 (the TPM seal without systemd): the fix of the conflict on Alpine.
- IDEA-0033 (the external mode): not part of this ADR.
