# ADR-0024: Public web presence is optional

- Status: Proposed
- Date: 2026-11-22

## Context

Some functions need a public web presence of the organization:
- the join link with its landing page (ADR-0019);
- `.well-known/magrathea` discovery on the domain of the organization;
- public TLS certificates (ACME) on the enrollment endpoint.

Some organizations do not have a public domain for Magrathea, or do not want one. Examples: a home lab, a
network without internet access, or an organization that does not want a public endpoint. Magrathea must
also operate for them. Magrathea must not depend on a central service that we operate.

## Decision

- The core of Magrathea needs only server nodes that new devices can reach, and TLS with pins. It does not
  need a domain, a public TLS certificate, a join host or `.well-known`.
- The public web presence is an addition. The admin enables each part separately: join host, `.well-known`
  domain, ACME.
- Without a public web presence, the join channels are the **join file** and the **join QR code**.
- The join QR code then contains the descriptor directly: `MGJ1:<base45(compact binary descriptor)>`. The
  prefix and base45 use the QR alphanumeric mode. Only the Magrathea app and `magrathea join` read this format.
- We do not use a custom URL scheme (for example, `magrathea://`). Other apps can register the same scheme and
  get the token.
- The endpoints in the descriptor can be IP addresses and ports. If an endpoint has no public TLS certificate,
  `pins` are mandatory. The client refuses such a descriptor without pins.
- With the offline root, the pin is the root key. The root signs the TLS certificates of the nodes. Thus, a
  change of the nodes does not make old descriptors invalid. Without the offline root, the pins are the SPKI
  hashes of the TLS keys of all current nodes. The client accepts a connection when one pin matches.
- Magrathea signs each join file and each `MGJ1` QR code. With an offline cluster root, the confirmation
  screen shows the organization as verified. Without it, the screen shows the fingerprint of the network. The
  user can compare this fingerprint through a different channel.
- All other external services are also optional. Example: Android push through Firebase Cloud Messaging or
  UnifiedPush. Push carries only a signal that something changed, never data.
  Without push, the app finds new events through the overlay.

## Consequences

- Magrathea operates without a domain, a public certificate or a central service.
- Pinned TLS gives more security than the public CA system. A wrong public CA cannot make a valid endpoint.
- Without a join host, a user must install Magrathea before the user scans the QR code. The camera app of
  the phone shows only text.
- Without `.well-known`, there is no self-service join with only a domain name. Each user needs a file or a QR
  code.
- The pins in old descriptors can become incorrect when the admin changes the server nodes. The descriptors
  have the same short life as their tokens. Thus, the effect is small.
- New devices must still reach at least one server node through the underlay network (internet, LAN or VPN).
- Refer to `plans/03-onboarding.md` and ADR-0019.
