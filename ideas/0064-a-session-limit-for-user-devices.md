# IDEA-0064: A session limit for user devices

- Status: Promoted to ADR-0099 and plan 68 (2026-12-25)
- Date: 2026-12-25
- Related ADRs: ADR-0002 (a conflict of security and resilience: the default stays the resilient option, the admin
  selects the other one), ADR-0014 (the server nodes enforce the limit through the certificates, not the client),
  ADR-0059 (the confirmation limit: this idea is a shorter form of it)

## Idea

An admin can set a **session limit** for user devices: the owner of the device must log in again after this time,
for example each 12 hours. The admin sets it for the network, a group of users, a user or a profile, in the layers of
the idle limit and the confirmation limit (ADR-0059).

- The session limit is a confirmation limit in hours. A login of the owner on the device (`magrathea login`, the
  TUI, the web GUI, the Android app, an OIDC login) confirms the device, as it does now.
- The server nodes enforce it: they sign no certificate for the device after the end of the session. The
  operational certificate of the device ends at the end of the session or before it, so the tunnels end at that
  time. A client that does not ask for the login gets no new certificate.
- The device warns the user before the end of the session (`magrathea status`, the TUI, the tray, the app, a
  notification), and the login starts a new session at once.
- At a disconnect, the agent can delete its operational certificate, so that the next connect needs a login when the
  session ended. This is a function for the ease of use, not a control (ADR-0014).
- Only user devices. A service device (a server of a profile, without a person) never gets a session limit: a server
  must not stop because nobody logged in.
- The default is off (no session limit). The longest session is the confirmation limit; the shortest is a value
  that the renewal of the certificates permits (for example 1 hour).

## Reason

A stolen or lost device that nobody revoked keeps its access until its confirmation limit (at least 7 days, default
180 days) or its idle limit (default 30 days). A session of some hours makes this time much shorter. Some
organizations require a login each work day for remote access (a rule of compliance), and other products for remote
access have such a setting. With an IdP, a passkey or a browser session, the login is often one click.

A login at each connect is not possible as a control: a device with a valid certificate connects without the server
nodes, and security does not depend on the client (ADR-0014). The session limit is the control that the server nodes
can enforce.

## Notes

- The conflict with resilience (ADR-0002): the certificate lifetime is 4/3 × (B + 2 min), with the outage budget B
  (default 24 hours). A session limit of N hours needs certificates that end with the session, thus the devices of
  these users operate at most until the end of the session when no server node is reachable. A login also needs a
  server node. The review of the setting warns, and the documentation states it. Write the conflict down in the plan.
- A shorter certificate lifetime gives more renewals: the load of the server nodes and of the voters (the
  entitlements) for many users with short sessions. Measure it before a minimum value.
- The certificate of a session ends at the end of the session, not after the full lifetime: the signer must accept a
  shorter `NotAfter` for these devices. Check the rules of the signer (ADR-0052, ADR-0057) and the operational
  lifetime of the device.
- The bootstrap certificate: a device after the end of a session must still reach the server nodes for the login
  (as a lapsed device of an IdP user now).
- The relation to the liveness of an IdP (`-browser-max-age`, `-auth-max-age`, the coupling `session`): one setting
  or two? The session limit is for all users, also users without an IdP.
- The risk of a change: a shorter limit is low (as the confirmation limit), a longer one or `off` is high.
- The frontends: each frontend shows the end of the session and has the login (the parity of plan 55).
