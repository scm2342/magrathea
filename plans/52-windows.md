# 52 – Windows: the agent, the tray and the test VMs

This plan is the design of Windows as a device (Phase 8c, ADR-0030). It has no release yet: Windows comes after the
soft release (plan 48). The decisions of questions 412 to 414 apply. Questions 415 to 420 are open. Magrathea has no
cgo (ADR-0004): all code for Windows is Go, and the calls into Windows use `golang.org/x/sys/windows`.

The test environment (§5) comes first: the owner has no Windows machine. A Nix derivation installs Windows 11 into a
disk image once, and the tests start VMs from that image (ADR-0082).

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

## 3. Decisions (the agent, small technical defaults)

- **The architectures**: `windows/amd64` (tested) and `windows/arm64` (built, not tested). Both have wintun and WFP.
- **The paths**: the binary and `wintun.dll` in `%ProgramFiles%\Magrathea` (the layout of Nebula:
  `dist\windows\wintun\bin\<arch>\wintun.dll`); the state in `%ProgramData%\Magrathea`. `%ProgramData%` is readable
  by all users: the installation sets a protected ACL on the folder (SYSTEM, Administrators, the service of the
  agent; §4 question 417). The paths come from the environment, not from a fixed `C:`.
- **The adapter**: the wintun adapter has the name `Magrathea` (the name that the user sees in the network settings).
- **DNS**: a rule of the Name Resolution Policy Table (NRPT) for the zone sends its names to the overlay DNS server,
  as `/etc/resolver/<zone>` on macOS. The rule has a mark of Magrathea; a rule of another program stays. The keeper
  removes the rule when Nebula stops. Step f decides the API (the registry of the NRPT or the DNS client API), and
  level B shows that Windows uses the rule.
- **The installation**: `magrathea install` in a shell with the rights of an administrator copies the binary and
  `wintun.dll` to `%ProgramFiles%\Magrathea` (a folder of the administrators: the folder of Scoop belongs to the user,
  and a program of the user must not change the binary of a service), registers the services, and sets the ACLs.
  An update is `magrathea install` again, as on macOS. `magrathea uninstall [-purge]` removes them.
- **The log**: a file in `%ProgramData%\Magrathea\log` with a size limit; the Event Log only for an error before the
  log file is open.
- **The tray**: a `tray.UI` with `Shell_NotifyIcon` and a popup menu (Win32 through `x/sys/windows`, ADR-0061); the
  notifications as balloons of the same icon (Windows 10 and 11 show them as toasts). The autostart: the key `Run` of
  the user (`HKCU`).
- **The release**: a zip for each architecture (the binary, `wintun.dll` from the signed wintun release of its
  authors, the licenses), in `SHA256SUMS` and signed with minisign as the other files; a Scoop manifest from
  `SHA256SUMS` (`release scoop`, as `release homebrew`). No MSI and no Authenticode signature until the purchase
  (ADR-0011): SmartScreen shows a warning for the zip.
- **The feature gate** (plan 23): a Windows device reports `windows/<arch>` as its platform in the posture. The
  review warns for each function that the platform does not have (as for macOS, question 405).

## 4. Open questions (the owner; `plans/06-open-questions.md`)

- 415: the transport of the agent socket (AF_UNIX or a named pipe) and the identity of the peer.
- 416: which local users may use the agent socket, and the role of UAC.
- 417: the processes: the services and their accounts.
- 418: the protection of the device keys.
- 419: exit node, kill switch and the DNS mode full in the first Windows release.
- 420: the order of Windows and FreeBSD after the soft release.

## 5. The test environment (ADR-0082)

The levels are the levels of macOS (plan 51 §4): A (the unit tests on Windows), B (the agent as a service in a test
network, as an administrator), C (the desktop session, guided, by the owner).

### 5.1 The image

- **The inputs** (all fixed by a hash):
  - the Windows 11 ISO of the owner: `requireFile`; the owner adds it once with
    `nix-store --add-fixed sha256 <file>.iso`;
  - the virtio drivers (`virtio-win.iso` of the Fedora project), the Win32-OpenSSH MSI of Microsoft (the ISO has no
    OpenSSH payload, and the build has no network) and the wintun zip: `fetchurl`;
  - `nix/windows/autounattend.xml` and `nix/windows/setup.ps1` in the repository.
- **`packages.x86_64-linux.windows-golden`**: a derivation with `requiredSystemFeatures = [ "kvm" ]` (the Nix daemon
  has it, ADR-0032). It starts QEMU (q35, OVMF with Secure Boot, a TPM 2.0 from swtpm: the requirements of
  Windows 11) without a network, installs Windows without a person, runs `setup.ps1`, and stops the VM. The output is
  a compressed qcow2 file.
- **The configuration in the image**:
  - Windows 11 Pro, installed with the generic installation key of Microsoft for Pro (public; it installs and does
    not activate, question 413);
  - the local accounts `admin` (Administrators) and `user` (Users), with fixed test passwords;
  - OpenSSH Server with a test key from the repository (the VMs have no network outside the test);
  - Windows Update, the automatic sample submission of Defender and the sleep are off. The real-time protection of
    Defender stays on: it is a part of a real Windows, and it can find problems of an unsigned binary.
- **The cache**: the build runs once (the spike measures the time; expected 20 to 40 minutes) and again only when an
  input changes. The image is not reproducible bit by bit (Windows writes random SIDs and times); this is not a
  problem for a cache. `check-windows` keeps a GC root in `.cache/windows/`, so that `nix-collect-garbage` does not
  delete the image.
- **The license**: the image contains Windows. It must not go to another store: `allowSubstitutes = false`, and the
  Windows derivations are not in `checks` (else `check-remote` sends them to nixbuild.net, and `check` needs the ISO
  of the owner). They are in `legacyPackages.x86_64-linux.windowsTests`.

### 5.2 The runs

- Each run starts the VM from a new copy-on-write layer on the image (a qcow2 overlay in the build folder). Each run
  thus starts from the same clean Windows, as a NixOS VM test.
- **Level A** (`check-windows`): the test binaries of all packages, built on Linux with `GOOS=windows go test -c`,
  copied with `scp` and run as `admin`. The report goes into the log and into `.cache/windows-test/`.
- **Level B** (`windows-level-b`): a server node in a NixOS VM and the Windows VM on one test network. The spike
  decides the driver: the NixOS test driver with the Windows VM on its VDE network, or a small driver of its own. The
  steps are the steps of macOS level B: `magrathea install`, the join, the login of the owner, the ping through the
  tunnel, disconnect and connect, the NRPT rule, an installation over a running one, `uninstall -purge`.
- **Level C** (`windows-level-c`): the Windows VM with a window on the desktop of the owner, and a guided script as
  `darwin-level-c`: the tray before and after the join, the notifications, the autostart, a ping.
- The levels are not in `check`: one Windows VM needs approximately 6 GB of memory and 4 CPUs. After the soft
  release, the free Windows runners of GitHub can also run level A for the public repository.
- An agent in the sandbox can run all levels except C: the Nix daemon starts the VMs.

## 6. Steps

| Step | Content |
|------|---------|
| a | The binary compiles for Windows (the stop of Nebula without `syscall.Kill`); `go vet` of the code and the tests for `windows/amd64` in the check `go-test` |
| b | The spike (`plans/spikes/windows-vm.md`): the image without a person and without a network in the Nix sandbox, the time and the size, SSH, Nebula with wintun and a ping from a NixOS VM. Then `windows-golden` and level A (`check-windows`); the tests that assume Linux get a reason or a fix |
| c | The identity of a local user as a type (a uid or a SID) in the agent; the agent socket of Windows (questions 415, 416) |
| d | The paths and their ACLs; `magrathea service` and the services; `magrathea install` and `uninstall` (question 417) |
| e | Nebula on Windows: `wintun.dll`, the adapter `Magrathea`, the start and the stop through the service |
| f | DNS: the NRPT keeper and its check in `internal/hostdns` |
| g | The device keys (question 418); the key protection in the posture and in the frontends |
| h | Exit node and kill switch (question 419): the device says what it can not do, and the review warns |
| i | The tray (`Shell_NotifyIcon`), the notifications, the autostart |
| j | The release: the zips, the Scoop manifest, `release sign` refuses a release without them |
| k | The documentation (marked "not tested" until level C); levels B and C |

## 7. Related

- Questions 412 to 420; plan 48 (the soft release); plan 51 (macOS, the model of this plan); plans 09 and 14.
- ADR-0004, ADR-0011, ADR-0030, ADR-0032, ADR-0061, ADR-0082.
