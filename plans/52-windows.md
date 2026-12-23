# 52 – Windows: the agent, the tray and the test VMs

This plan is the design of Windows as a device (Phase 8c, ADR-0086). Release 0.49 (the owner, 2026-12-16): Windows comes
after OpenBSD and FreeBSD (plan 57, question 479; question 420 had Windows first). The decisions of questions 412 to 420
apply (ADR-0082, ADR-0083). Magrathea has no cgo (ADR-0004): all code for Windows is Go, and the calls into Windows use
`golang.org/x/sys/windows`.

The test environment (§5) comes first: the owner has no Windows machine. A Nix derivation installs Windows 11 into a
disk image once, and the tests start VMs from that image (ADR-0082).

Status: release 0.49; steps a to l done (2026-12-17; the security round SR-2026-12-17, S-382 to S-402, plan 30);
level C waits for the owner (`windows-level-c`).

## 1. Today

- `GOOS=windows go build ./cmd/magrathea` fails only in `internal/agent/processswitch.go` (`syscall.Kill`).
  `go vet` for `windows/amd64` finds no other errors (2026-12-08).
- Nebula 1.12 (the patched copy in `third_party/nebula`) operates on Windows: the TUN device through wintun, the
  routes, a WFP filter that lets the overlay traffic through Windows Defender Firewall (`tun.windows_bypass_wdf`),
  no registration of the overlay addresses in the DNS of the host, and the network category. It loads
  `wintun.dll` from `dist\windows\wintun\bin\<arch>\` next to the binary.
- At runtime, the client path of Magrathea assumes Linux or macOS:

| Area | Linux and macOS | Windows today |
|------|-----------------|---------------|
| The agent socket | a Unix socket; the peer as a uid (`SO_PEERCRED`, `LOCAL_PEERCRED`); polkit or groups | each call is refused (no peer credentials) |
| The identity of a local user | a uid (`ownUID`, the owner of the onboarding, the switch) | a SID; no uid |
| The paths | `/var/lib/magrathea`, `/run/...`, `/var/db/...` | not the paths of Windows |
| The processes | systemd units; launchd with `magrathea service` | `magrathea service` stops ("only on Linux") |
| Nebula | the device `mg0` or a `utunN` | wintun needs the rights of an administrator; no `wintun.dll` in the release |
| DNS | `resolvectl`; `/etc/resolver/<zone>` | not set, and no message |
| Exit node, kill switch | `ip rule`, nftables (Linux); not on macOS (question 405) | do not operate |
| Keys | systemd credentials (TPM2) or files | files without an ACL |
| The tray | D-Bus; AppKit through purego | stops |
| The release | tarballs, packages, Homebrew | no Windows files |

## 2. Decisions of the owner

- 412 (2026-12-08): Windows 11 is the target. Windows 10 has no support from Microsoft since 2025-10-14; the code
  can operate on it (the same APIs), and the documentation marks it "not tested".
- 413 (2026-12-08): the test image has no product key. The test VMs run without activation.
- 414 (2026-12-08): the tests run in VMs on the host of the owner, made by Nix from the ISO of the owner and kept in
  the Nix store (§5). No WSL2 (it runs Linux code and tests nothing of Windows), no Windows machine.
- 415 to 419 (2026-12-08): the security model of §4 (ADR-0083): AF_UNIX with the SID of the peer (2026-12-17: a named
  pipe, ADR-0088); SYSTEM, the elevated administrators and the user who joined; two services; DPAPI; no exit node and no
  kill switch at first.
- 420 (2026-12-08): Windows comes before FreeBSD after the soft release. Replaced by 479 (2026-12-15, ADR-0086):
  OpenBSD and FreeBSD (plan 57) come before Windows.

## 3. Decisions (the agent, small technical defaults)

- **The architectures**: `windows/amd64` (tested) and `windows/arm64` (built, not tested). Both have wintun and WFP.
- **The paths**: the binary and `wintun.dll` in `%ProgramFiles%\Magrathea` (the layout of Nebula:
  `dist\windows\wintun\bin\<arch>\wintun.dll`); the state in `%ProgramData%\Magrathea`. `%ProgramData%` is readable
  by all users: the installation sets a protected ACL on the folder (SYSTEM, Administrators, the service of the
  agent; §4). The paths come from the environment, not from a fixed `C:`.
- **The adapter**: the wintun adapter has the name `Magrathea` (the name that the user sees in the network settings).
- **DNS**: a rule of the Name Resolution Policy Table (NRPT) for the zone sends its names to the overlay DNS server, as
  `/etc/resolver/<zone>` on macOS. The rule has a mark of Magrathea; a rule of another program stays. The keeper removes
  the rule when Nebula stops. Step f: the keeper of `magrathea nebula` (SYSTEM) writes the rule into the local NRPT of
  the registry (`DnsPolicyConfig`, a key of its own with a fixed GUID and a comment; the values of
  `Add-DnsClientNrptRule`: the namespace `.<zone>`, the overlay addresses as the DNS servers, `ConfigOptions` 8,
  `Version` 2) and empties the DNS cache; level A shows that Windows uses such a rule. The stub port of Windows is 53 (a
  rule has no port). Each user can bind port 53 on Windows (S-181): the rule exists only while each UDP socket and each
  TCP listener on the port of each overlay address belongs to the process of the service `MagratheaAgent`
  (`GetExtendedUdpTable`, `GetExtendedTcpTable`). The keeper writes `dns-status.json` into `run` for the agent; the
  service `Magrathea` and `magrathea uninstall` also remove the rule (a Nebula that the service killed). The search
  domains (`dns.search`) and the mode full are not on Windows.
- **The installation**: `magrathea install` in a shell with the rights of an administrator copies the binary and
  `wintun.dll` to `%ProgramFiles%\Magrathea` (a folder of the administrators: the folder of Scoop belongs to the user,
  and a program of the user must not change the binary of a service), registers the services, and sets the ACLs.
  An update is `magrathea install` again, as on macOS. `magrathea uninstall [-purge]` removes them.
- **The log**: a file in `%ProgramData%\Magrathea\log` with a size limit; the Event Log only for an error before the
  log file is open. Step d: `log\service.log` (the service `Magrathea` and its Nebula) and `log\agent\agent.log` (the
  agent), each a new file at 5 MB with 5 old files; `magrathea install` registers the two sources of the Event Log.
- **The folders** (step d): `%ProgramData%\Magrathea` (the join file `join.mgjoin`), `state` (the state of the agent),
  `run` (the status files of Nebula), `log` and `log\agent`. Each folder has the owner Administrators and a
  protected DACL: SYSTEM and Administrators may do all; the service SID of the agent may read the folders and the logs,
  write `log\agent`, and owns `state`; the users have no access. A new folder gets its rights when it is made
  (`CreateDirectory` with the descriptor). A folder that exists gets them again only when it is a folder (no reparse
  point) and its owner is SYSTEM, Administrators or TrustedInstaller: a user can make a folder in `%ProgramData%` first,
  and the owner keeps the right to change the DACL. `%ProgramFiles%\Magrathea` has the same owner and the read and run
  rights for the users. The paths come from the known folders of Windows (`SHGetKnownFolderPath`), then from the
  environment.
- **The services under the SCM** (step d): `magrathea agent` and `magrathea service` see that the service control
  manager started them (`svc.IsWindowsService`): the output goes to the log file, and a stop or a shutdown of Windows is
  a stop request (`internal/svcstop`, as SIGTERM). An end without a stop request is an error, so that the recovery
  actions (a start again after 1, 5 and 30 seconds, also after an exit with an error) start the service again, as the
  service of Unix starts the agent again. The service `Magrathea` stops Nebula through the end of the standard input of
  the child (Windows has no SIGTERM), and kills it after 15 seconds; the input also ends when the service ends.
- **Install and update** (step d): `magrathea install` needs an elevated token. It stops the services, copies the binary
  through a new file (a binary that runs gets the name `magrathea.exe.old`), copies
  `dist\windows\wintun\bin\<arch>\wintun.dll` from the folder of the binary (the layout that Nebula loads), makes the
  folders, registers or updates the services, adds `%ProgramFiles%\Magrathea` to the `Path` of the machine, and starts
  the services. `magrathea uninstall` removes the services, the sources of the Event Log, the `Path` entry and the
  folder of the binary (a binary that runs goes at the next start of Windows); `-purge` also removes
  `%ProgramData%\Magrathea`.
- **The generation store of Windows** (step e): the account of the agent can not make symlinks. `current` is a folder
  with a copy of the generation and the file `.target` (its target, `generations/<n>`); `previous` is a file with its
  target. A change writes the copy into a new folder (`.target` last), gives the old `current` a temporary name, then
  gives the copy the name `current`. Nebula reads `current\nebula.yml` again at each reload, so the path stays the same.
  When a change stops between the two renames, the next read gives the name `current` back to the newest old copy. The
  store refuses a file with the name `.target`.
- **The control socket of Nebula** (step e): the named pipe `\\.\pipe\ProtectedPrefix\Administrators\magrathea-nebula`
  of Nebula 1.12 (`localapi`): only SYSTEM and the administrators can make a pipe under this prefix, so no other process
  can make it first. Its DACL admits SYSTEM, the administrators and the group of the configuration: the service SID of
  the agent (`-nebula-socket-group`). The status files of Nebula (the firewall, the DNS) stay in
  `%ProgramData%\Magrathea\run` (`RUNTIME_DIRECTORY`, the agent option `NebulaRunDir`).
- **The tray**: a `tray.UI` with `Shell_NotifyIcon` and a popup menu (Win32 through `x/sys/windows`, ADR-0061); the
  notifications as balloons of the same icon (Windows 10 and 11 show them as toasts). The autostart: the key `Run` of
  the user (`HKCU`).
  - The implementation (step i): `tray.NotifyIcon` has a hidden top-level window (it gets `TaskbarCreated` after a new
    start of Explorer) and its message loop on a locked OS thread; `Show` and `Notify` post a message to it. A click
    on the icon opens the page "start" (as on Linux); a right click opens the menu (`TrackPopupMenu`); a click on a
    balloon opens its page. `-install-autostart` writes the value `Magrathea` of `HKCU\...\Run` with the command
    line of the C runtime. Small defaults (decided by the agent): a tray with its own console (a start through `Run`
    or from Explorer) leaves the console (`FreeConsole`, the window closes) and logs into
    `%LOCALAPPDATA%\magrathea\tray.log`; the browser opens through `ShellExecute` (also for `magrathea gui` and the
    login). Level C tests the icon on a desktop.
- **The release**: a zip for each architecture (the binary, `wintun.dll` from the signed wintun release of its
  authors, the licenses), in `SHA256SUMS` and signed with minisign as the other files; a Scoop manifest from
  `SHA256SUMS` (`release scoop`, as `release homebrew`). No MSI and no Authenticode signature until the purchase
  (ADR-0011): SmartScreen shows a warning for the zip.
  - The implementation (step j): `nix/release.nix` builds `magrathea-<v>-windows-amd64.zip` and `…-arm64.zip` (the
    full build; `magrathea.exe`, `dist\windows\wintun\bin\<arch>\wintun.dll` and the license of wintun, the
    README, `doc\`, the licenses and the notices; sorted names and fixed times) and the SBOM
    `magrathea-<v>-windows.cdx.json`; `nix/windows/wintun.nix` is the one source of wintun for the release and the
    tests. `release sign` refuses a release without them (the rule of `check-dist`), signs the zips, and writes the
    manifest of `release scoop` to `dist/scoop-<tag>/magrathea.json`. The bucket is the repository
    `scm2342/scoop-magrathea` (decided by the agent, as the Homebrew tap of question 444; the owner makes it). No
    minimal build for Windows.
- **The feature gate** (plan 23): a Windows device reports `windows/<arch>` as its platform in the posture. The
  review warns for each function that the platform does not have (as for macOS, question 405).

## 4. The security model of Windows (ADR-0083, ADR-0088)

- **The agent socket** (question 415, ADR-0088): the named pipe `\\.\pipe\magrathea-agent`. The spike windows-peer
  showed that the agent as a virtual service account can not open the process of a peer of an AF_UNIX socket. For
  each connection the agent reads the first bytes of the request and reads the SID, the elevation and the groups from
  the token of `ImpersonateNamedPipeClient`. The DACL of the pipe permits the connect only to SYSTEM, Administrators and
  the user who joined; the pipe rejects remote clients. The agent makes the first instance of the pipe
  (`FILE_FLAG_FIRST_PIPE_INSTANCE`), and the clients check that the owner of the pipe is the service SID of the agent
  (no false agent of another user). The user who joined gets only the access of a client (`winpipe.ClientAccess`,
  `0x120083`), and the clients ask for exactly it: `GENERIC_WRITE` of a pipe has `FILE_CREATE_PIPE_INSTANCE`, and more
  instances of that user would have the trusted owner (S-382). When another program holds the name, the agent of a
  joined device stops, and the recovery actions of the service start it again (S-384).
- **The users of the socket** (question 416): SYSTEM, a member of Administrators with an elevated token (as `sudo`), and
  the user who joined (by SID). Windows has no polkit: the agent itself gives the user who joined the actions that
  polkit gives an active user without the password of an admin (use, join, switch, forget, grant); the settings and the
  actions for another user (switch-other, forget-other, credential-other, grant-other) need an administrator. Before the
  join only an administrator can use the socket: the join needs "Run as administrator", and the SID of that user is the
  user who joined (also with an elevated token; only SYSTEM records no user, as root on Unix). An administrator without
  elevation is a normal user: the group Administrators is "deny only" in that token. The frontends tell the user to
  start them "as administrator" for an operation of an administrator.
- **The processes** (question 417): two services.
  - `MagratheaAgent` runs `magrathea agent` as the virtual account `NT SERVICE\MagratheaAgent`: no rights of an
    administrator; it owns the state in `%ProgramData%\Magrathea`.
  - `Magrathea` runs `magrathea service` as LocalSystem: Nebula (wintun needs it) and the DNS keeper, started and
    stopped by the switch of ADR-0066.
  - The code that runs as LocalSystem is the code that runs with `CAP_NET_ADMIN` on Linux. This is a conflict of
    security and resilience that the platform decides (ADR-0002), as on macOS.
- **The device keys** (question 418): DPAPI with the scope of the machine; the ACL of the key files permits only the
  service SID of the agent, SYSTEM and Administrators (the Nebula key also the service `Magrathea`). It protects
  against a copy of the state folder, not against an administrator or a copy of the whole disk (BitLocker protects a
  disk of a machine that is off). The posture reports `dpapi`; the frontends and the documentation say the limit. The
  TPM (through TBS, with `go-tpm`) is a later step.
  - The implementation (step g): the device keys are `SealedKeys`, as with the credentials of systemd (ADR-0062). The
    agent makes the two wrapping keys at its first start and keeps them as DPAPI blobs (`agent-key.dpapi`,
    `nebula-key.dpapi`) in the state folder; the folder ACL (§3) applies to them. The additional entropy
    `magrathea/v1/<name>` binds a blob to its name. The service `Magrathea` gives Nebula the path of
    `nebula-key.dpapi` (`MAGRATHEA_DPAPI_KEY`), and Nebula opens only that blob. When encrypted keys exist without
    the two blobs, the agent does not make new wrapping keys (they can not open the keys): it reports the error, and
    the admin restores the files or the device joins again. A first start that stopped between the two blobs makes
    two new blobs (no encrypted key exists yet).
- **Exit node, kill switch, the DNS mode full** (question 419): not in the first Windows release, as on macOS
  (question 405). The device says it in `magrathea exit` and `status` and refuses a selection; the review warns for a
  Windows device with an exit mode, the kill switch or the DNS mode full.
  - The implementation (step h): the agent of Windows has the reason `exitUnsupported` (as macOS, OpenBSD and
    FreeBSD); `magrathea exit` and `status` show it, and the agent refuses a selection. The review names the
    devices with the platform `windows/…` of their last posture report. The agent writes no device name into
    `routing.json`: the keeper of `magrathea nebula` changes nothing on the host (no nftables, no full tunnel). The
    tray shows the item "Exit node" only for an offer (as on macOS).

## 5. The test environment (ADR-0082)

The levels are the levels of macOS (plan 51 §4): A (the unit tests on Windows), B (the agent as a service in a test
network, as an administrator), C (the desktop session, guided, by the owner).

### 5.1 The image

- **The inputs** (all fixed by a hash):
  - the Windows 11 ISO of the owner: `requireFile`; the owner adds it once with
    `nix-store --add-fixed sha256 <file>.iso`. The commands `check-windows`, `windows-level-b` and `windows-level-c`
    make indirect GC roots for the ISO and the image in `.cache/windows/` (`iso.gcroot`, `image.gcroot`), and
    `windows-image` for the ISO. Thus the GC of the host does not delete them (it deleted the ISO on 2026-12-22);
  - the Win32-OpenSSH MSI of Microsoft (the ISO has no OpenSSH payload, and the installation has no network) and the
    wintun zip: `fetchurl`. The disk is AHCI, the CDs are on USB and the network is e1000e: Windows has the drivers,
    so the virtio drivers are not necessary. QEMU 10.2.4 crashed at random with AHCI (QEMU 11.1 of nixos-26.11 has
    the fix); an NVMe disk often broke the boot configuration (the spike windows-vm);
  - `nix/windows/autounattend.xml`, `nix/windows/setup.ps1` and `nix/windows/seed.ps1` in the repository.
- **The derivation** `legacyPackages.x86_64-linux.windowsTests.image` (`nix/windows/install.sh`): QEMU with KVM in
  the Nix sandbox (q35, OVMF with Secure Boot and the keys of Microsoft, a TPM 2.0 from swtpm with the interface CRB:
  the requirements of Windows 11) without a network installs Windows without a person, runs `setup.ps1`, and stops
  the VM. The output is a compressed qcow2 file, the UEFI variables, the firmware and the TPM state (about 11 to 17
  minutes, 12 GB). The build log shows each boot of the firmware, the steps of `setup.ps1` and each minute the size
  of the disk.
- **The workarounds of QEMU** (the spike windows-vm): a new QEMU process for each boot of Setup (`-no-reboot`; the
  warm reset hung), a monitor command each 5 seconds (without one, the firmware did not start), and the vCPUs only on
  the performance cores of a hybrid Intel CPU (`nix/windows/pcores.sh`; else Windows stopped with
  WHEA_UNCORRECTABLE_ERROR).
- **The fallback** (question 485): the devshell command `windows-image` runs the same `install.sh` outside the Nix
  sandbox into `.cache/windows/image`. There the QEMU monitor is available (screenshots: `WINDOWS_SHOTS=1`). The
  derivation `windowsTests.imageDebug` keeps a screenshot of each minute in its output.
- **The configuration in the image**:
  - Windows 11 Pro, installed with the generic installation key of Microsoft for Pro (public; it installs and does
    not activate, question 413);
  - the local accounts `admin` (Administrators) and `user` (Users), with fixed test passwords;
  - OpenSSH Server without a key: at each boot a task of SYSTEM (`seed.ps1`) reads a seed CD with the file
    `magrathea-seed`, the key of the run for `admin` and an optional `setup.ps1` (as the BSD images; the repository
    has no private key);
  - Windows Update, the automatic sample submission of Defender and the sleep are off. The real-time protection of
    Defender stays on: it is a part of a real Windows, and it can find problems of an unsigned binary.
- **The cache**: Nix builds the image once and again after a change of the ISO or of the installation files. The
  image is not reproducible bit by bit (Windows writes random SIDs and times); this is not a problem for a cache.
- **The license**: the image contains Windows. It stays in the local store (`allowSubstitutes = false`) and never
  goes to another host; the Windows tests are not in `checks` (else `check-remote` sends them to nixbuild.net, and
  `check` needs the ISO of the owner). They are in `legacyPackages.x86_64-linux.windowsTests`.

### 5.2 The runs

- Each run is a derivation (`windowsTests.runs.<test>`, `nix/windows/test.nix` and `run.sh`, in the Nix sandbox): it
  starts the VM from a new copy-on-write layer on the image of the store. Each run thus starts from the same clean
  Windows, as a NixOS VM test. The fallback `windows-run <test>` runs the same test outside the sandbox on the image
  of `windows-image` (the output in `.cache/windows-test/<test>-<time>`).
- **Level A** (`check-windows`): the test binaries of all packages, built on Linux with `GOOS=windows go test -c`,
  copied with `scp` and run as `admin`. The report goes into the log and into `.cache/windows-test/`.
- **The run `services`** (`windowsTests.runs.services`, steps d and e; not in `check`): `magrathea install` twice (an
  update), the accounts, the SID type and the recovery actions of the two services, the rights of the folders, the
  `Path` entry, the agent pipe ("not joined yet" for an elevated administrator; "access denied" for the account `user`);
  Nebula of the service with a configuration in `state\current` and a lighthouse on the build host: the adapter
  `Magrathea`, a ping, the control pipe ("access denied" for `user`), the stop through the file `disconnected` (through
  the input, without a kill) and the start again; a start again by the SCM after a crash of the agent, the stop of the
  SCM, and `magrathea uninstall -purge`.
- **Level B** (`windows-level-b`, `windowsTests.levelB`): a server node in a NixOS VM and the Windows VM on one test
  network. The steps are the steps of macOS level B: `magrathea install`, the join, the login of the owner, the ping
  through the tunnel, disconnect and connect, the NRPT rule, an installation over a running one, `uninstall -purge`.
  - The implementation (step k): the NixOS test driver (`nix/windows/level-b.nix`) starts `run.sh` as a process
    with a second network card on the VDE network of the test (`WIN_QEMU_EXTRA`; a static address 192.168.1.50). The
    script of the run only waits; the test script sends the commands through SSH. The test also checks the device
    list on Windows and on the laptop (`keys: Windows DPAPI`), `Resolve-DnsName`, the NRPT key and
    `Get-DnsClientNrptRule`, and after `uninstall -purge` no services, no folder and no NRPT key. A server node drops
    ICMP by default: the test sets the rule `allow from user:alice to node:n1 icmp`. It takes about 3 minutes.
- **Level C** (`windows-level-c`): the Windows VM with a window on the desktop of the owner, and a guided script as
  `darwin-level-c`: the tray before and after the join, the notifications, the autostart, a ping.
  - The implementation (step k): `windows-run level-c` on the image of the store with `WIN_DISPLAY=gtk` and a USB
    tablet (`nix/windows/level-c.nix`). The terminal asks the owner for an invitation of the real network and a peer
    to ping, copies them with the binary to `C:\dl`, makes two shortcuts on the desktop (the script; the tray without
    elevation), and types the password of `admin` through the QEMU monitor. `level-c.ps1` asks for the elevation, and
    asks the owner with message boxes (the mouse: the VM has a US keyboard). The steps: the installation; the tray
    before the join (refused: only an administrator before the join, §4); the join in the elevated terminal; the tray
    after the join (the icon, the tooltip, the menu without "Exit node", a click opens the web GUI); the DPAPI blob
    and its ACL; disconnect and connect through the menu; the name and the ping of the peer; the notifications (the
    network card off for 90 s); "Forget network" through the tray (the self-revocation: the disk of the run is deleted
    after it); the autostart (and a new sign-in, asked in the terminal). The report goes to `.cache/windows-test/`. The
    check `windows-level-c-scripts` parses both scripts.
  - Found while writing level C: before the join, the tray said "the agent does not answer: start it" to an
    administrator without elevation (the pipe refuses the connect, an error of the dial, not of the API). Now the tray
    treats a refused connect as "this user may not use Magrathea", with the next step of the platform
    (`hint.RefusedNext`; Windows: `magrathea join` in a terminal as administrator).
- The levels are not in `check`: one Windows VM needs approximately 6 GB of memory and 4 CPUs. After the soft
  release, the free Windows runners of GitHub can also run level A for the public repository.
- An agent in the sandbox can run all levels except C: it starts the VMs with `/dev/kvm`.

## 6. Steps

| Step | Content |
|------|---------|
| a | The binary compiles for Windows (the stop of Nebula without `syscall.Kill`); `go vet` of the code and the tests for `windows/amd64` in the check `go-test` |
| b | The spike (`plans/spikes/windows-vm.md`): the image without a person and without a network in the Nix sandbox, the time and the size, SSH, Nebula with wintun and a ping from a NixOS VM. Then the image in the Nix sandbox (question 485) and level A (`check-windows`); the tests that assume Linux get a reason or a fix |
| c | The identity of a local user as a type (a uid or a SID) in the agent; the agent socket of Windows, the elevated token (§4) |
| d | The paths and their ACLs; `magrathea service` and the services and their accounts (§4); `magrathea install` and `uninstall` |
| e | Nebula on Windows: `wintun.dll`, the adapter `Magrathea`, the start and the stop through the service; the generation store of Windows (no symlinks for `current` and `previous`: the account of the agent has no right to make them) |
| f | DNS: the NRPT keeper and its check in `internal/hostdns` |
| g | The device keys with DPAPI (§4); the protection `dpapi` in the posture and in the frontends |
| h | No exit node and no kill switch (§4): the device says it, and the review warns |
| i | The tray (`Shell_NotifyIcon`), the notifications, the autostart |
| j | The release: the zips, the Scoop manifest, `release sign` refuses a release without them |
| k | The documentation (marked "not tested" until level C); the texts of the frontends that name `sudo` say "Run as administrator" on Windows (for example `magrathea status` before the join, found in the run `services`); levels B and C |
| l | The security round of release 0.49 (the skill `security-round`, plan 30): the whole tree, with extra attention on the code of Windows (the named pipe and its DACL, the impersonation, the services and their accounts, the ACLs, DPAPI); then the full `check` and the status commit |

## 7. Related

- Questions 405, 407, 412 to 420, 479; plan 48 (the soft release); plan 51 (macOS, the model of this plan); plans 09
  and 14.
- ADR-0002, ADR-0004, ADR-0011, ADR-0030, ADR-0032, ADR-0086, ADR-0061, ADR-0066, ADR-0082, ADR-0083.
