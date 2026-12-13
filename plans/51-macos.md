# 51 – macOS: the agent, the tray and a Homebrew tap (release 0.39)

This plan is the design of release 0.39 (plan 48 §5, question 357). The decisions of questions 379 to 381 and 387 to
390 apply. Magrathea has no cgo (ADR-0004): all code for macOS is Go, and the calls into the system frameworks use
`purego` (question 379).

## 1. Today

- The binary and the minimal build `magrathea-agent` compile for `darwin/arm64` and `darwin/amd64` without a change.
- Nebula (the patched copy in `third_party/nebula`) operates on macOS: `utun`, the routes, the control socket.
- At runtime, the client path of Magrathea assumes Linux:

| Area | Linux | macOS today |
|------|-------|-------------|
| The agent socket | `SO_PEERCRED`; `/run/magrathea-agent/` from systemd | each call is refused (no peer credentials); `/run` does not exist |
| The paths | `/var/lib/magrathea`, `/run/magrathea` (systemd) | not the paths of macOS |
| Nebula | a user with `CAP_NET_ADMIN`; the device `mg0` | a `utun` needs root; Nebula ignores `mg0` and takes a free `utunN`, but `dns.json` and `routing.json` name `mg0` |
| DNS | `resolvectl` for the link | not set, and no message |
| Exit node, kill switch | `ip rule`, a routing table, `so_mark`, nftables | do not operate; `ip` is not found every 10 seconds |
| The service | systemd units, sysusers, polkit (`magrathea install`) | `install`, `up` and `service` stop with a message |
| Keys | systemd credentials (TPM2), else files | files with mode 0600 (the protection "none") |
| The tray | D-Bus (StatusNotifierItem, notifications) | stops: no session bus |

## 2. Decisions (the agent, small technical defaults; question 405: the owner)

- **The paths** (the default of macOS daemons): the state in `/var/db/magrathea`, the sockets in
  `/var/run/magrathea-agent/agent.sock` and `/var/run/magrathea/nebula.sock`. The agent makes the folder of its
  socket (launchd does not). One table of the defaults for each operating system replaces the constants.
- **The processes** (as Alpine with OpenRC, plan 42 §2.4): one launchd daemon `org.magrathea.service` in
  `/Library/LaunchDaemons` runs `magrathea service`, the root supervisor. It makes the folders of the state and of
  the sockets at each start (launchd makes no runtime folder, and `/var/run` is empty after a restart), starts the
  agent as the user `_magrathea`, and starts Nebula while the configuration exists and the device is connected (the
  switch of ADR-0066 through the file `disconnected`; the agent uses `-nebula-supervised`). Nebula runs as root: a
  `utun` and the routes need it; there is no capability as `CAP_NET_ADMIN`. This is a conflict of security and
  resilience (ADR-0002) that the platform decides: the code that runs as root is the code that runs with
  `CAP_NET_ADMIN` on Linux (Nebula, the DNS keeper), not the agent. `install` makes the user and the group
  `_magrathea` with `dscl`.
- **The agent socket** (question 380): root, the members of the group `admin` and the user who joined. The peer
  credentials come from `LOCAL_PEERCRED` and `LOCAL_PEERPID`. No polkit, no prompt for a password.
- **The device of Nebula**: on macOS the device name is empty (Nebula takes the next free `utunN`). `dns.json` and
  `routing.json` have no device name then; the keepers in `magrathea nebula` ask Nebula (`Control.Device`) when they
  need the name.
- **DNS**: a file `/etc/resolver/<zone>` (`nameserver <overlay address>`, `port 53`), written by `magrathea nebula`
  (root), removed when Nebula stops. A file that is not of Magrathea stays (the first line marks the files of
  Magrathea). The mode full sends only the names of the zone to the stub resolver on macOS (the other names use the
  DNS of the system), and the search domains do not apply: `magrathea status` says it. `internal/hostdns` has the
  keeper and the check for each operating system.
- **Keys** (question 407, ADR-0081; it replaces question 381): plain files, as on Alpine, until a binary with a
  Developer ID. The system keychain stopped the device at each update (a binary without a signature changes its
  identity for macOS).
- **The service**: `sudo magrathea install` copies the binary to `/Library/Magrathea/bin` (a folder of root: the folder
  of Homebrew belongs to the user, and a program of the user must not change the binary that runs as root), makes the
  user and the group `_magrathea`, writes the plist and starts it with `launchctl bootstrap`. After `brew upgrade`,
  `sudo magrathea install` again installs the new binary. `magrathea uninstall` stops and removes it. The user switch
  and "Forget network" use the switcher of `magrathea service` (no launchd switcher). `magrathea up` stays Linux only.
- **The tray** (question 379, the spike passed): a `tray.UI` for the menu bar with purego (the model of
  `internal/tray` stays); the notifications through osascript.
- **The server node** (question 388): `magrathea server` runs on macOS for the test network on the Mac (SQLite in
  pure Go operates on darwin). No launchd plist for a server node in 0.39.

## 3. Decisions of the owner

- 405 (2026-12-06): no exit node and no kill switch on macOS in 0.39 (pf and the route socket are a separate design).
  It must be transparent: the device says it, and the review warns.

## 4. Steps (Phase 1 without the Mac; each step with tests on Linux)

| Step | Content |
|------|---------|
| a | Done: the table of the defaults for each operating system; the peer credentials of macOS; `magrathea service` on macOS (the agent as `_magrathea`, Nebula as root, the socket group `admin`) |
| b | Done: `dns.json` and `routing.json` without a device name are valid (the device of Nebula); the gateway keeper does not touch the host without one. The DNS keeper of macOS takes the name from Nebula (`Control.Device`) when it needs it (step c) |
| c | Done: `internal/hostdns` (the keeper and the check for each operating system): `resolvectl` on Linux, the files in `/etc/resolver` on macOS (removed when Nebula stops; a file of another program stays); `magrathea service` on macOS starts Nebula with its DNS keeper |
| d | Done (question 405): no calls of `ip` and `nft` (step b); the agent of macOS uses no exit node, says why in `magrathea exit` and `status`, and refuses a selection; the review names each device of macOS (the platform of its last posture report) with an exit mode or the DNS mode full |
| e | Done: `sudo magrathea install` and `uninstall [-purge]` on macOS: the copy of the binary in `/Library/Magrathea/bin`, the user `_magrathea` (`dscl`, an ID from 300 to 499), the plist of `magrathea service`, the log `/var/log/magrathea.log` with its rotation (newsyslog) |
| f | Done: `magrathea tray` on macOS names `magrathea gui` and stops; the spike in `spikes/macos-purego` (the menu bar, a notification, the keychain; `plans/spikes/macos-purego.md`) waits for the Mac |
| g | Done: `go vet` of the code and the tests for `darwin/arm64` in the check `go-test` (both builds); the tarballs of macOS (arm64, amd64, both builds) in the release, and `release sign` refuses a release without them; `release homebrew` writes the formula from `SHA256SUMS` (the check `release-tool-rules` tests it with `ruby -c`) |
| h | Done: the documentation (marked "not tested" until level C); the formula of step g. The public tap starts with the soft release |
| i | Done: `check-darwin` (level A: the check `go-test` for `aarch64-darwin` through the remote builder); `darwin-level-b` (level B: the package `darwin-level-b` built on the Mac, run as root through the test account with the forced command `nix/darwin/forced-command.sh`; the report in `.cache/darwin-test/`) |

Phase 2 (the Mac, questions 387 to 390): the spike passed (2026-12-06, `plans/spikes/macos-purego.md`). Next:

| Step | Content |
|------|---------|
| j | Done: `tray.MenuBar` (AppKit through purego: the icon, the tooltip, the menu from `tray.Menu`, changes on the main thread), the notifications through osascript (the text as arguments, not in the script), `-install-autostart` writes a LaunchAgent; the tray loop runs in a goroutine, the event loop on the main thread. The run on the Mac: level C |
| k | Done: `internal/keychain` (purego); `magrathea service` reads agent-key and nebula-key from the system keychain and gives them through a pipe (`MAGRATHEA_KEYS_FD`); the agent and Nebula use the encrypted keys of ADR-0062; the protection `keychain` in the posture and the frontends; `uninstall -purge` deletes the items; the limit in the documentation (question 406). Replaced by ADR-0081 (question 407): the keys are files; `internal/keychain` stays for a signed binary |
| l | Level A passes (2026-12-06, cc2f0eb4: 64 packages on the Mac of the owner; the first run found the join with `-dir` and five tests that assumed Linux). Level B passes (2026-12-06, run 6 on macOS 27.2.1, Apple silicon; the runs before found the group of the agent socket and port 53 of the stub resolver, both fixed). Level C passes (2026-12-07, the owner: the installation, the join through the tray, the credentials, the overlay network; more tests by hand); the script `darwin-level-c` (`nix/darwin/level-c.sh`) guides the owner in the desktop session (the tray before the join, the join through the tray, the command and the keys, the menu, disconnect and connect, a ping, the notifications, the autostart) and writes a report. The first runs found: the second `install` failed (launchd removes the old job some time after `bootout`); an update stopped the device (the keychain, ADR-0081); the shell of nix-darwin does not read `/etc/paths.d` (now also the link `/usr/local/bin/magrathea`). Level B now installs a second time. Gatekeeper and the Homebrew tap: after the tag |
| m | The field test of the Homebrew tap (2026-12-13, the owner, release 0.44.0): `brew install scm2342/magrathea/magrathea` and `sudo magrathea install` work. Found: (1) the tray started only at the next login (it needed `magrathea tray -install-autostart`): now `sudo magrathea install` writes the LaunchAgent of all users and starts the tray for the user at the screen (level B checks it); (2) the login with an IdP in the web GUI (Safari) ended with "not authorized": the browser did not send the cookie of the GUI after the redirect of the IdP (fixed, the VM test `oidc` with Chromium); (3) a start before `sudo` with the password dialog of the system: IDEA-0048 (an app bundle with a signature of Apple); (4) after the join through the tray, its items gave "404 page not found": the tray kept its GUI of the time before the join (fixed, the VM test `tray`); (5) `magrathea tray -remove-autostart` said "No autostart entry" while the entry of all users started the tray: it now says how to stop that entry for the own user; (6) the login page of an IdP user offered the password and the passkey, which the network refuses (`oidc.local_credentials refused`): the web GUI now shows only the IdP, as the TUI. The owner confirmed (1), (2), (4) and (6) on the Mac with a build of `main` (the join by domain through the tray, the items of the tray, the login with the IdP in Safari) |

The test network of level B (question 388: the server node on the Mac itself; the agent decides the details):

- A server node and a device on one Mac can not both have a `utun`: each Nebula of macOS adds the route of the
  overlay network to its device, and the second one fails ("failed to add route"). The Nebula of the server node runs
  without a TUN device (`tun.disabled: true`, a second file in its configuration folder): it is the lighthouse and
  answers a ping itself, so a ping of the device to the node goes through the tunnel. The Nebula of the node runs
  with `-resolved=false`: only the device writes `/etc/resolver`.
- The node: `server init -root-on-node` (the offline root in the same process; acceptable for a test network that
  lives some minutes), `server run` without the signer (the keys of the node as files), the endpoint `127.0.0.1`,
  all folders in a temporary folder.
- The device: `sudo magrathea install` of the build under test, the join through the agent, a login of the owner
  (TOTP), a policy that permits ICMP to the node, the ping, disconnect and connect, `/etc/resolver`, then
  `uninstall -purge` and the removal of the test network.

## 5. Release 0.44 (plan 05)

- The join through an IdP or an access request (`-idp`, `-device`, `-web`, `-request`) goes through the guided
  onboarding of the agent (decided by the agent, 2026-12-13): `StartOnboardRequest` has the method and its flags
  (the IdP, the login through the edge, the device grant, the claims, `accept_documents`), and the engine asks no
  question for them. Before, these flags skipped the agent, and the join could not write `/var/db/magrathea`. An
  invitation with a token refuses a method. The required documents of an access request through the agent: accepted
  only with `-accept-documents` (the agent shows their titles); else the user accepts them after the approval. The
  `magrathea-join` of Alpine (`-agent-only`) also takes these flags now.
- The local hooks (plan 54 §6; decided by the agent, 2026-12-13): `magrathea service -hooks` runs `magrathea hooks`
  as its child, as root, and starts it again with the backoff of the agent. No second launchd daemon: the service
  writes and rotates the log (S-182), and the children of the service share it. `sudo magrathea install -hooks` writes
  the plist with `service -hooks` (off by default); `-hooks=false` turns them off; without the flag, `install` keeps
  the choice of the installed plist (an update with `brew upgrade` does not turn them off). Alpine gets the same flag
  (`MAGRATHEA_SERVICE_ARGS`); there the hooks have the restrictions of the service (S-100). Tests: the unit tests of
  the plist and the arguments; the VM test `pkg-alpine` (a hook at start, disconnect and connect; a crash of the
  hooks).
- The backups (decided by the agent, 2026-12-13): `install` makes `/var/db/magrathea` and excludes it from Time
  Machine with a fixed path (`tmutil addexclusion -p`); `uninstall -purge` removes the exclusion. A failure is a
  warning (the installation continues). It makes the risk of ADR-0081 smaller (a copy of the keys in a backup); other
  backup programs are the job of the admin (the documentation says it).

## 6. Related

- Questions 357, 379 to 381, 387 to 390, 405; plan 48 §5; ADR-0004, ADR-0011, ADR-0030, ADR-0069, ADR-0071.
