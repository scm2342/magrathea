# Spike: gomobile and the emulator in Nix

- Date: 2026-11-27
- Nebula version: 1.12.0
- Test: `nix build .#spike-android-emulator` (`nix/android.nix`, code in `spikes/android/`)

## Question

Can Nix build a gomobile `.aar` with the Nebula core and an APK, and can a `check` derivation run the app in an
Android emulator, so that Nebula in the app reaches another Nebula host through the VpnService (plan 28, ADR-0039)?

## Method

- `androidenv` of nixpkgs 26.05 (the flake accepts the Android SDK License): platform 33, build tools 34.0.0,
  NDK 29.0.14206865, emulator 36.5.11, the system image `android-33;default;x86_64`.
- `spikes/android/core`: `Start(fd, config)` runs `nebula.Main` with `overlay.NewFdDeviceFromConfig`.
- `gomobile bind -target=android/amd64 -androidapi 33` with `golang.org/x/mobile` from the `go.mod` of the spike.
- The APK without Gradle: `javac`, `d8`, `aapt2 link`, `zipalign`, `apksigner` of the SDK. A small Java app: an
  activity starts a VpnService; the VpnService makes the TUN (10.99.0.2/24) and gives its file descriptor to Go.
- The test derivation (`requiredSystemFeatures = [ "kvm" ]`): a Nebula lighthouse on the build host with a
  disabled TUN (it answers pings), the emulator headless (`-no-window -gpu swiftshader_indirect`), `adb install`,
  `appops set … ACTIVATE_VPN allow` (no consent dialog), `am start`, then `adb shell ping 10.99.0.1`.

## Result

- The emulator boots in 19 s in the sandbox. Nebula in the app makes the handshake with the lighthouse at
  10.0.2.2 (the build host), and the ping through the VPN succeeds:
  `64 bytes from 10.99.0.1: icmp_seq=1 ttl=64 time=14.8 ms`.
- `gomobile bind` runs `go mod tidy` on its own module. With `GOPROXY=off` and only the modules of `go mod
  download`, it writes an incomplete `go.mod` ("missing module declaration"). Thus, the fixed-output derivation of
  the module cache runs `gomobile bind` once with the network; `GOSUMDB=off` keeps the checksum database out of the
  cache. A rebuild (`nix-store --check`) gives the same output.
- The `.aar` for x86_64 has a `libgojni.so` of 30 MB.
- Nebula tries to make its control socket in `/var/run/nebula`: the core must turn it off on Android.
- gomobile writes stderr to logcat with the priority E (`GoLog`): the core should log to logcat itself with the
  correct priorities.

## Decision

- The design of plan 28 operates: one process, the TUN file descriptor of the VpnService, Nebula in Go.
- The emulator test can be a `check` (question 128): it needs KVM, approximately 2 GB of downloads (the system
  image, the SDK, the NDK) and some minutes.
- The app build without Gradle is sufficient for a spike; the app of 0.10c uses Kotlin and Gradle (plan 09), and
  this spike is the fallback if the Gradle dependencies in Nix are too difficult.

## Effect on ADRs and ideas

- ADR-0039: confirmed (the emulator test in `check` is feasible).
