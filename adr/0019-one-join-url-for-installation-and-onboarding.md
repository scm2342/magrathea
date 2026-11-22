# ADR-0019: One join URL for installation and onboarding

- Status: Proposed
- Date: 2026-11-22

## Context

A user can receive a join link or a QR code before Magrathea is installed. The link must then help with the
installation. When Magrathea is installed, the same link must continue the onboarding. The token in the link must
not leak.

## Decision

- The join link and the QR code are one HTTPS URL: `https://<join host>/j#v1.<descriptor with token>`.
- The token and the descriptor are in the URL fragment. Browsers do not send the fragment to servers.
- If the app is installed, Android App Links (later iOS Universal Links) open the app directly.
- Otherwise, a static landing page shows the installation for the platform of the user. It then gives a
  "Continue in app" button or the `magrathea join` command with the full link.
- We do not use deferred deep links through app stores.
- The client always shows a confirmation screen (organization, network, effects) before the enrollment.

## Consequences

- One QR code operates for all users, with or without Magrathea.
- Servers, proxies, logs and link scanners do not see the token.
- On Android without a deferred deep link, the user must tap "Continue in app" after the installation.
- Each node supplies the landing page and `assetlinks.json`. The join host name points to more than one node.
- The confirmation screen protects against join links from attackers.
- The join link needs a join host. Without a public web presence, use a join file or an `MGJ1:` QR code
  (ADR-0024).
- Refer to `plans/03-onboarding.md`.
