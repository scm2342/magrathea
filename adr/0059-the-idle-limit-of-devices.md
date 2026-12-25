# ADR-0059: The idle limit and the confirmation limit of devices

- Status: Accepted (implemented in release 0.28)
- Date: 2026-12-01

## Context

The credential of a device is its signing key, not its certificate (ADR-0027). The node renews the certificates of
each active device that signs a request. The short lifetime of the operational certificate limits the time that a
revoked device keeps its access; it does not ask the owner again. Thus a lost or stolen device that nobody revoked
keeps its access for all time. Only OIDC users have a check of the owner (ADR-0053).

A bug report of 2026-12-01 (the Android app after a long time off, fixed in release 0.27) started the
discussion. The owner wants: a device can be offline for a long time, and comes back without a new join; but after
a period without use, a person must confirm it, and this must be nearly invisible. A device that stays on renews
all the time, so the owner also wants a maximum time without a confirmation. Plan 35, questions 238 to 243.

ADR-0002: security first, ease of use very close. ADR-0014: the control is on the node, not on the device.

## Decision

- **The idle limit.** A device that did not renew for longer than its idle limit needs a confirmation before the
  node renews its certificates: a user device needs a login of its owner on this device; a service device needs the
  confirmation of an admin or an approver. Then it continues without a new join. The state of the device stays
  `active`.
- **The node measures the idle time**, from the last certificate that the cluster issued to the device, but not
  before the feature gate switched on.
- **Layers.** Two network defaults (user devices: 30 days; service devices: `off`), then the user or the profile,
  then the device. The most specific value applies; `inherit` takes the value of the layer above.
- **Risk classes.** A longer value than the layer above, or `off` under a duration, is risk high (the network
  default: critical); a shorter value is risk low (the network default: medium). The review warns about the longer
  values.
- **Minimum.** At least 2 × the operational lifetime of the device, and at least 7 days.
- **The confirmation limit.** A device needs the same confirmation at the latest after this time since its last
  confirmation, also when it renews all the time. The same layers, risk classes and minimum; defaults: user
  devices 180 days, service devices `off`. A warning shows 14 days before the end. A login of the owner on the
  device confirms it (the node writes the confirmation into the state); one confirmation counts for both limits.

## Consequences

- A lost user device loses its access after the idle limit (when it is off) or after the confirmation limit (when it
  stays on), also when nobody revoked it. Its tunnels end at the latest one operational lifetime after that. A
  revocation stays the only way to stop a device at once.
- Ease of use: a person who uses a device less than once in 30 days logs in once at the next connect, and each
  user device needs a login of its owner at least once in 180 days (with a warning before). Service devices are not
  affected by default.
- An admin must confirm an idle service device of a profile with a limit: the work count and a metric show it.
- The state gets the values of the layers and the confirmations (a migration and a feature gate, plan 23).
- A renewal in the background (IDEA-0027) must not count for the idle time.
- The node that renews checks the limits, as the state of the device; the entitlements of the voters (ADR-0052) do
  not depend on the time. A compromised node can renew an idle device; this helps only an attacker who also has the
  signing key of the device.
- The check of a device that was offline during a CA rotation (plan 35 §5): it keeps its trust; no fix necessary.

## Related ideas

- IDEA-0027 (the renewal on Android while the VPN is off; rejected on 2026-12-01): more difficult if it comes back.
  A renewal in the background must not count as a renewal for the idle time.
- IDEA-0050 (WireGuard clients through a bridge): the confirmation limit replaces the renewal for a peer without
  a certificate.
- IDEA-0064 (a session limit for user devices): a confirmation limit in hours, with certificates that end with the
  session; it would lower the minimum of 7 days for user devices only.
