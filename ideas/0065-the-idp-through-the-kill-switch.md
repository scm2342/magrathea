# IDEA-0065: The IdP through the kill switch after the end of the network access

- Status: New
- Date: 2026-12-26
- Related ADRs: ADR-0099 (the network access limit), ADR-0014 (security does not depend on the client)

## Idea

When the network access of a device ends and the device has `exit.mode required` (the kill switch), the device
permits traffic outside the tunnel only to the IdP of the login (its addresses from the discovery document), for the
time of a login. Then the owner can log in through the IdP in the browser of the device.

## Reason

Today the kill switch drops all traffic outside the tunnel, and the bootstrap certificate reaches only the API of the
server nodes. A user of an IdP with a short limit can not log in on the device after the end of the network access
(SR-2026-12-26, S-551). Release 0.55 only warns in the review and tells the user to log in with `-device` on another
device.

## Notes

- The exception is a hole in the kill switch: it must be narrow (the IdP only, only after the end, only during a
  login) and visible in the status of the device.
- An alternative: the server nodes proxy the IdP for the bootstrap certificate (as the edge does), so no hole in the
  kill switch is necessary.
- Android: the VPN of the system has its own rules for the traffic outside the tunnel.
