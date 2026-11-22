# ADR-0012: Hosted service for package repositories

- Status: Accepted
- Date: 2026-11-22

## Context

Linux users want APT, YUM/DNF and APK repositories. A self-hosted repository adds operational work and a
security risk.

## Decision

At a later stage, use a hosted service for the package repositories. Do not host them ourselves. Do not supply
them at the start. Candidates: Cloudsmith, packagecloud, Gemfury. Select the service before the start of this
stage.

## Consequences

- Less operational work.
- We depend on an external service. GitHub Releases also has all packages. Thus, a failure of the service has a
  small effect.
- Open: which service (`plans/06-open-questions.md`).
