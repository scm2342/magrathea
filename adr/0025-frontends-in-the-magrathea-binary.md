# ADR-0025: Frontends in the Magrathea binary

- Status: Accepted (in part superseded by ADR-0041: pages from the Go server, not an SPA)
- Date: 2026-11-22

## Context

The admin functions must not need a central web service. Each admin and each user must be able to use them
from a device in the network.

A web GUI that a server node supplies has problems without a public web presence (ADR-0024):
- The node has no TLS certificate that the browser trusts. The browser shows a warning.
- Passkeys (WebAuthn) need a secure context and a domain name. They do not operate with an IP address or with a
  certificate that the browser does not trust.

Browsers accept `http://127.0.0.1` and `http://localhost` as a secure context.

## Decision

- The `magrathea` binary contains all frontends:
  - `magrathea tui`: the TUI;
  - `magrathea gui`: a local web server on `127.0.0.1` that supplies the web GUI. It opens the browser.
- Both frontends have admin functions and user functions (status, settings, "add device").
- The local web server connects to the cluster API through Nebula. The browser connects only to the local
  web server.
- The local web server makes a random secret at each start. It gives the secret to the browser in the URL
  fragment. Without this secret, the server refuses all requests. The server also checks the `Host` and
  `Origin` headers. This prevents access from other local users and DNS rebinding.
- One **Go client library** contains the API client, the session handling, the control of the local agent and
  the common actions (for example, "list pending devices", "approve"). The CLI, the TUI, the local web server,
  the Android core (gomobile) and later desktop apps use this library.
- A web GUI that the server nodes supply is optional. The admin enables it only with a TLS certificate that the
  browsers trust. By default, it is available only through Nebula (as before).

## Consequences

- Admins do not need a central or public web service. Each device with Magrathea has the full admin interface.
- Passkeys operate in the local web GUI. All local web GUIs use the RP ID `localhost`. Thus, the phishing
  protection of passkeys is weaker than with a real domain (refer to `plans/13-frontends-and-users.md`).
- A web GUI needs a device that is in the network and has Magrathea. A browser on a different computer is not
  sufficient.
- The library makes later desktop apps easy. For example, a Wails app can show the same SPA. (Note 2026-12-02: the
  desktop app for Linux is a tray in pure Go that opens the local web GUI, not a Wails app; ADR-0061.)
- Security does not depend on the frontend (ADR-0014). The server checks all permissions.
- Refer to `plans/13-frontends-and-users.md`.

## Related ideas

(Added 2026-12-02; the ADR is older than ADR-0031.)

- IDEA-0029 (minimal builds without the frontends): a second build of the same module with build tags; it does
  not change this decision.
- IDEA-0049 (a local read model for the frontends on a slow link): the read model is in the same binary as the
  frontends; it does not change this decision.
