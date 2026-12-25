# 09 – Build and distribution

## Principles

- **Nix is the build tool.** One `nix build` command makes each artifact. CI uses the same commands as the
  developer.
- **The artifacts are static.** Magrathea uses `CGO_ENABLED=0`. Thus, the binary does not use `/nix/store` at
  runtime. Nix builds the binary one time. Then Nix puts the same binary into all package formats. The exceptions
  with cgo are the C ABI library `libmagrathea-serviceid` (ADR-0098, plan 66 §10; the check
  `cgo-only-in-the-library`) and the Android core.
- **One binary for each platform.** The binary contains `server`, `agent`, `nebula`, `tui`, `join` and `admin`.
  Refer to [04-language-decision.md](04-language-decision.md).
- **Native tools only when necessary.** The Android build uses Gradle. The iOS build uses Xcode. Nix supplies
  the toolchains for these builds where possible.

## Nix structure

```
flake.nix                    inputs + flake-parts.lib.mkFlake; it only imports the modules
nix/
  packages.nix               magrathea (host), cross matrix, web GUI, package formats, pinned Nebula
  nebula.nix                 Nebula, pinned (nixpkgs can be older), with the patches in third_party/patches
                             (ADR-0040)
  cross.nix                  mkMagrathea { goos, goarch, goarm? } → static binary
  devshells.nix              numtide/devshell: go, gopls, golangci-lint, buf, protoc plugins,
                             nebula, nebula-cert, nfpm, msitools, rcodesign, android SDK/NDK (optional shell)
  checks.nix                 go test, golangci-lint, treefmt, NixOS VM tests
  nixos-module.nix           services.magrathea.server / services.magrathea.agent
  darwin-module.nix          nix-darwin launchd service for the agent
  tests/                     NixOS VM tests (cluster, partition, recovery; refer to 08)
```

Rules:
- Use `flake-parts` with one module for each subject. `flake.nix` stays small.
- Use `numtide/devshell` through its flake-parts module. Use `devshell` commands for frequent tasks (for
  example, `gen-proto`, `run-cluster`).
- Use `treefmt-nix` (gofumpt, nixfmt, prettier, buf format) and `git-hooks.nix` for pre-commit hooks.
- Pin all inputs in `flake.lock`. Update them with a scheduled CI job.
- Use `buildGoModule` with `vendorHash`. The web GUI is Go only (ADR-0041). Embed the GUI in the Go
  binary.
- `systems`: `x86_64-linux`, `aarch64-linux`, `aarch64-darwin`, `x86_64-darwin`. These are the developer and CI
  hosts. The target platforms are a separate list (refer to *Targets*).
- Expose `packages`, `apps`, `devShells`, `checks`, `nixosModules`, `darwinModules` and `overlays.default`.
- Use a binary cache (for example, Cachix or attic) for CI and for the users.

### NixOS VM tests

`nixosTest` starts one or more VMs with a virtual network. The Nix daemon runs them, so no test needs root on
the host (ADR-0032, refer to 14). This is the test environment for the resilience
test matrix in [08-resilience.md](08-resilience.md). Examples: three server nodes and four agents; stop nodes,
partition the network, and do `kill -9` on the agent. `nix flake check` runs these tests.

## Targets

Magrathea supports the same platforms as Nebula. Before release 1.0, compare this list with the current Nebula
release artifacts.

### Order of platform support (ADR-0013)

| Stage | Platforms | Notes |
|-------|-----------|-------|
| 1 | **Linux**: amd64, arm64, 386, armv6, armv7, riscv64, ppc64le, mips, mipsle, mips64, mips64le | first platform; NixOS and all distributions |
| 2 | **Android**: arm64, armv7, amd64 | second platform |
| 3 | **all other platforms**: macOS, Windows, FreeBSD, OpenBSD, NetBSD, iOS | order: macOS, OpenBSD, FreeBSD, Windows, NetBSD after a request; iOS after the purchase (ADR-0086) |

The order is for the support (tests, packages, documentation). It is not for the architecture. The code must not
prevent a platform of a later stage. Thus, CI builds the binaries of stage 3 from the start. But CI does not test
them until their stage starts.

### Test tiers in each stage

| Tier | Meaning |
|------|---------|
| 1 | CI tests each commit. Release blocker. |
| 2 | CI builds each commit. Tests run before each release. |
| 3 | best effort |

- Linux amd64 and arm64 are Tier 1 from stage 1. All other Linux architectures are Tier 2.
- Android arm64 is Tier 1 from stage 2. Android armv7 and amd64 are Tier 2.
- In stage 3, each new platform starts at Tier 2. It becomes Tier 1 when CI can test it.

The Go cross-compilation is pure (no cgo). Thus, a Linux CI host builds all binary targets (verified, spike
cross-sqlite):
- **Agent**: all targets in the table. OpenBSD binaries use the system libc (a Go requirement); all others are
  static. Size approximately 8 MiB (stripped, with Nebula, without frontends).
- **Server** (`magrathea server`): all targets except the mips family and NetBSD arm64, because
  `modernc.org/sqlite` does not support them. These hosts can be agents, gateways and lighthouses, but not
  Magrathea nodes.
- Android uses gomobile with cgo (Phase 5).
- The C ABI library `libmagrathea-serviceid.so.0` uses cgo with the C toolchain of the pinned nixpkgs (ADR-0098): Linux
  amd64 and arm64 with glibc, the arm64 build with the cross compiler of `pkgsCross` (plan 66 §10).

## Formats

| Platform | Format | Built with | Notes |
|----------|--------|-----------|-------|
| NixOS / Nix | flake package + NixOS module | Nix | primary Linux format |
| Linux | `.tar.gz` (static binary) | Nix | for all architectures |
| Linux | `.deb`, `.rpm`, Alpine `.apk`, Arch `.pkg.tar.zst` | `nfpm` in a Nix derivation | contains the systemd units (`magrathea-agent`, `magrathea-nebula`; ADR-0009; a server node also `magrathea-server`, `magrathea-server-nebula`, `magrathea-signer` and `magrathea-signer-key`, ADR-0049) and the default directories |
| Linux (servers) | OCI image | `dockerTools.buildLayeredImage` | for `magrathea server`; needs `NET_ADMIN` and `/dev/net/tun` |
| macOS | `.tar.gz` (universal binary) | Nix (`lipo` from cctools, or a two-architecture tarball) | for Homebrew |
| macOS | signed and notarized `.pkg` | `rcodesign` (operates on Linux) + pkg tools | delayed: purchase; for MDM; installs the launchd daemon |
| Windows | `.zip` | Nix | contains `wintun.dll` |
| Windows | `.msi` | `wixl` (msitools) in Nix | delayed: purchase; installs the Windows service; signed with `osslsigncode` |
| FreeBSD, OpenBSD, NetBSD | `.tar.gz` | Nix | FreeBSD port at a later time |
| Android | `.apk` (signed), `.aab` | Gradle + gomobile; Nix supplies SDK, NDK and Gradle dependencies | refer to *Android* |
| iOS | `.ipa` | Xcode on a macOS host | delayed: purchase |

### Formats that we do not use

- **AppImage**: Magrathea is a daemon. It needs root or `CAP_NET_ADMIN`, a TUN device and a system service.
  AppImage is for desktop applications that a user starts. It does not install services. A static binary in a
  tarball gives the same portability.
- **Flatpak, Snap**: Their sandboxes block TUN devices and system services.
- **DMG**: Use a DMG only for a `.app`. Magrathea has no native macOS GUI at this time. The `.pkg` format is
  correct for a daemon. If we make a macOS GUI app at a later time (Network Extension), we add a DMG.

## Delivery channels

Until the move to GitHub, development is private and there are no public releases (ADR-0034). The channels
below start with the move.

| Platform | Channel | Stage | Notes |
|----------|---------|-------|-------|
| all | GitHub Releases (all artifacts + checksums + signatures) | start | source for all other channels |
| Nix | our flake + binary cache | start | |
| Servers | OCI image on `ghcr.io` | done (0.46) | The image of the edge (question 455): `edge-image-oci`, a deterministic OCI layout of the image; `release sign` signs its digest (`magrathea-edge-image-<version>.digest`), `release publish` pushes it with `skopeo --preserve-digests` and compares the digest of the registry; only version tags; the chart has `image.digest` (a chart can not hold the digest of its own image: the image has the store paths of the source); cosign later |
| macOS | Homebrew tap (`brew install <org>/tap/magrathea`) | start | Homebrew does not need a signed CLI binary |
| Windows | Scoop | start | uses the zip; no signature necessary |
| Android | our own F-Droid repository (static files, for example on GitHub Pages) | start | `fdroidserver` from Nix makes the repository |
| Android | APK from GitHub Releases (also for Obtainium) | start | |
| Android | F-Droid main repository | start | F-Droid builds from source. Reproducible builds let F-Droid publish our signature. |
| Debian, Ubuntu, Fedora, RHEL | APT and DNF repositories on GitHub Pages (question 444) | release 0.42 | refer to *Package repository hosting* |
| Arch | AUR (`magrathea-bin`, `magrathea`) | later | |
| Nix | nixpkgs | later | after the first stable release |
| macOS | homebrew-core | later | after the first stable release |
| FreeBSD | ports / `pkg` | later | |
| macOS | signed and notarized `.pkg` | delayed: purchase | refer to *Platforms that need a purchase* |
| Windows | signed `.msi` + winget | delayed: purchase | |
| Android | Google Play | delayed: purchase | |
| iOS | App Store / TestFlight | delayed: purchase | |

## Platforms that need a purchase

We plan these platforms now. But we start their support only after the purchase. The architecture must not
prevent them. For example, the Go core must stay usable from gomobile for iOS.

| Platform or channel | Necessary purchase | Effect of the delay |
|---------------------|--------------------|---------------------|
| macOS `.pkg` (notarized) | Apple Developer Program (yearly fee) | macOS users install through Homebrew. Without notarization, a downloaded binary shows a Gatekeeper warning. |
| iOS app | Apple Developer Program + a Mac with Xcode (or a hosted macOS runner) | no iOS client |
| Windows `.msi` + winget (signed) | code signing certificate (or Azure Trusted Signing) | Windows users install through Scoop or the zip. SmartScreen shows a warning. |
| Google Play | Google Play developer account (one-time fee) | Android users install through F-Droid or the APK. |
| macOS and Windows tests on real hardware | a Mac and a Windows machine, or hosted CI runners | CI uses hosted runners if they are free for the repository. Otherwise, darwin and windows go to Tier 2 until then. |

## Package repository hosting

Question 444 (release 0.42) replaces the hosted service of the first design: static apt and dnf repositories on
GitHub Pages of the public repository (`https://scm2342.github.io/magrathea/apt` and `…/rpm`).

- Nix makes the repositories from the packages of the release (the same files as on GitHub Releases): the apt
  metadata (`Packages`, `Release`) and the dnf metadata (`repodata/`). The service does not build packages.
- `release sign` signs the metadata with the offline GPG key of question 375 (`InRelease`, `Release.gpg`,
  `repomd.xml.asc`); the public key is `release/repo-key.asc`. dnf checks the signature of the metadata
  (`repo_gpgcheck`), and the metadata has the checksums of the packages.
- `release publish` replaces the content of the branch `gh-pages` with the repositories of the release (one commit,
  no history: only the newest release). Alpine keeps the files of the release (question 302).
- The packages are also on GitHub Releases. Thus, a failure of GitHub Pages has no effect on the other channels.

Do not use `curl | sh` as the primary install method. A small install script is permitted. It must verify the
signature before it installs.

### Optional: updates from the Magrathea cluster

The cluster can supply signed agent binaries through Nebula. Admins can then set the agent version for the fleet
(high-risk change set). Use this only for tarball installations. For packages, the package manager controls the
version.

The nodes only distribute the binaries. The agent verifies the release signature with the release key that is in
the agent binary. It does not accept a signature from a node or from the offline root. Thus, a compromised node
cannot send code to the fleet. The agent refuses a version that is older than its own version.

## Android

- The Go core (Nebula + agent logic) is a gomobile `.aar`. Nix builds it with the NDK from `androidenv`; the flake
  accepts the Android SDK License (question 127). The application ID is `io.github.scm2342.magrathea`, the minimum
  is API 33 (ADR-0039).
- The Kotlin app uses Gradle. Nix fetches the Gradle dependencies (`gradle.fetchDeps`). Thus, the build operates
  offline and is reproducible.
- F-Droid does not use Nix. Its build server runs Gradle and the gomobile build itself. Thus, the build must also
  operate without Nix. Keep the build scripts in the repository and give them pinned tool versions.
- Make reproducible builds for F-Droid. F-Droid then publishes the APK with our signature. Thus, a user can
  change between F-Droid, GitHub and Play without a reinstall.
- Release 0.10 (plan 28): `nix build .#android-aar` (the core for arm64-v8a, armeabi-v7a, x86_64; gomobile and
  gobind are tools of `go.mod`), `nix build .#android-apk` (the debug APK, with the test entry of the emulator test)
  and `nix build .#android-release` (the release APK of `VERSION`, unsigned). The toolchain: AGP 9.2.1, Gradle 9.4.1
  (`gradle_9`), compileSdk 37.0, build tools 37.0.0, JDK 17; the Maven dependencies in `nix/android-deps.json`
  (after a change: `nix build .#android-apk.mitmCache.updateScript && ./result`; in a sandbox without user
  namespaces with `USE_BWRAP=0`). The lock has only files that do not change upstream: the lint checks that read
  the indexes of Google Maven and the Google Play SDK Index are off (`android/app/build.gradle.kts`), and the check
  `android-deps-immutable` refuses an index or a snapshot in the lock. A pinned index got a new hash when Google
  published a new version, and the build failed on a store without the old download (2026-12-17). No R8 (gomobile
  reaches the classes through JNI); no dependency metadata block and no VCS information in the APK (F-Droid,
  reproducible builds).
- Signing: `release sign` (devshell, `release/README.md`) builds `android-release` from the tree of the tag, signs
  it with `apksigner` and the APK key of the owner, adds it to `SHA256SUMS` and signs it with minisign too. The
  owner makes the keystore once with `release apk-key <file>` (EC P-256, alias `magrathea`, PKCS12) and keeps it
  offline; a lost key means a new app for the users.
- Without Nix (F-Droid): `android/build-core.sh` (Go 1.27.5 or later, `patch`, the SDK and the NDK; it applies the
  Nebula patches, ADR-0040) writes `android/app/libs/magrathea-core.aar`, then Gradle 9.4.1
  (`android/gradle/wrapper/gradle-wrapper.properties`) builds the app. The metadata: `fastlane/metadata/android/` and
  the draft `android/fdroid/`. Not tested: the Gradle build without Nix and the F-Droid build (after the move to a
  public host, ADR-0034).

## Phase 1 release (step 9i)

Before the move to GitHub, the release is a local build (questions 71–73):
- `VERSION` (repository root) is the next release version (SemVer). The tag `v<VERSION>` marks the release
  commit. Development builds report `<VERSION>-dev` (without the commit: a change of the plans does not build
  the packages and VM tests again).
- `nix build .#release`: static tarballs `magrathea-<VERSION>-linux-<arch>.tar.gz` (binary, `README.md`,
  `contrib/`, `LICENSE-MIT`, `LICENSE-APACHE`) for all Linux targets of stage 1 (amd64, arm64, 386, armv6, armv7,
  riscv64, ppc64le, mips, mipsle, mips64, mips64le; mips with soft float) and `SHA256SUMS`. The tarballs are
  reproducible (sorted names, fixed times and owners, `gzip -n`); `nix build --rebuild .#release` gives the same
  bytes. The check `release` builds them at each `check` (Tier 2: build each commit).
- `contrib/`: the installation files for systemd, equal to the NixOS module: units (Nebula with only
  `CAP_NET_ADMIN`, the agent with only `CAP_NET_BIND_SERVICE` (release 0.4, DNS), the node with only
  `CAP_NET_BIND_SERVICE` (release 0.9.4, DNS on the node), none as root; the units make their directories),
  path units, a sysusers file, and the commands `magrathea-join` and `magrathea-server-init` (`runuser` to the user
  `magrathea`). The binary contains them (package `contrib`): `sudo magrathea install [-server]` writes them and
  enables the units, `sudo magrathea uninstall [-server] [-purge]` removes them (questions 77, 78). `-runtime`
  writes to `/run` (tests, a read-only `/etc`). The VM test `plain-systemd` tests both.
- Without systemd: `sudo magrathea up` (18, questions 74–76), VM test `up-mode`.
- On the mips family and NetBSD arm64, the binary has no `magrathea server` (build tags; no SQLite, spike
  cross-sqlite). `magrathea server` there prints a message and exits with 1. The client packages do not import
  the server packages.
- `release sign <minisign secret key> <APK keystore> <GPG home> [tag]` (devshell, since 0.11; before: `release-sign` and
  `release-sign-android`): checks the key files and the tag, builds the release and the APK from the tree of the
  tag (default `v<VERSION>`; `VERSION` in the tag must match) into `dist/<tag>/`, signs the APK, signs all files in
  one minisign call (one password prompt; the default trusted comment has the time and the file name), and
  verifies each signature with `release/minisign.pub` of the tag and the checksums. The procedure is in
  `release/README.md`.
- Later, with GitHub and CI: upload to GitHub Releases, keyless `cosign`, SLSA provenance and the SBOM (below).

## Signatures and supply chain

| Item | Tool |
|------|------|
| Release artifacts | `cosign` (keyless, through CI OIDC) and `minisign`; `SHA256SUMS` |
| Build provenance | SLSA provenance from CI |
| SBOM | from the Nix closure and `go.mod` (for example, `bombon` or `syft`) |
| macOS (delayed: purchase) | Developer ID signature + notarization with `rcodesign` |
| Windows (delayed: purchase) | Authenticode with `osslsigncode` (certificate from a CA, or Azure Trusted Signing) |
| APT and RPM repositories (release 0.42, question 444) | GPG of the metadata with the offline key `release/repo-key.asc` (`release sign`); APK: the files of the release with minisign |
| Android | APK signature scheme v2/v3; the key is in CI secrets with an offline backup |

Nix builds are reproducible. A user can do `nix build` and compare the hash with the release.

## CI

Until the move to GitHub, there is no CI server. Run `check` locally before each push (ADR-0034). The rest of
this section applies after the move.

- The Linux CI runner does all builds except iOS. It also does the macOS signature with `rcodesign`.
- A macOS runner runs the Tier 1 darwin tests. At a later time, it also builds iOS.
- A Windows runner runs the Tier 1 windows tests.
- Release procedure: tag → `nix build .#release` → sign → upload → update the Homebrew tap, Scoop, the F-Droid
  repository and the OCI image. At a later time, also update the hosted package repositories and winget.
