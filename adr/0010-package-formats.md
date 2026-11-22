# ADR-0010: Package formats

- Status: Accepted
- Date: 2026-11-22

## Context

Magrathea is a daemon. It needs root or `CAP_NET_ADMIN`, a TUN device and a system service.

## Decision

- Use: Nix package, static tarballs, deb, rpm, Alpine apk, Arch package, OCI image, `.pkg` (macOS), zip and
  MSI (Windows), APK and AAB (Android).
- Do not use: AppImage, Flatpak, Snap.
- Use DMG only if we make a native macOS `.app` at a later time.

## Consequences

- The formats can install system services.
- Desktop users do not get a one-file desktop application. The static tarball gives the same portability.
