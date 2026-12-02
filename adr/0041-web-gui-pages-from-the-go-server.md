# ADR-0041: The web GUI is pages from the Go server, without a JavaScript toolchain

- Status: Accepted
- Date: 2026-11-27

## Context

ADR-0025 decided that `magrathea gui` supplies "the SPA", and question 10 (plan 04) selected SvelteKit as a static
SPA, built with pnpm in Nix (plan 09). Phase 6 (plan 29) builds the web GUI now.

An SPA needs a JavaScript toolchain and many npm packages at build time. Magrathea is a security tool (ADR-0002):
each package is a part of the supply chain of the GUI that can read the session of an admin. An SPA also needs its
own API client in TypeScript, while the Go client library (`internal/admin`) already has the actions of the CLI,
the TUI and MCP.

The GUI runs on `127.0.0.1` on the device of the user. The latency is very small; a page per action is fast.

## Decision

- The local web GUI is pages that the Go server makes with `html/template`. The pages use the Go client library
  (`internal/admin`) directly, as the TUI does.
- No JavaScript toolchain and no npm packages. The GUI has a small JavaScript file of our own (WebAuthn, the
  updates of the status views), embedded with the pages and the CSS through `embed.FS`.
- The Content Security Policy permits only the scripts and styles of the GUI itself (no inline scripts).
- The other decisions of ADR-0025 stay (the local web server on `127.0.0.1`, the single-use secret, the cookie,
  `Host` and `Origin` checks, the client library, the optional web GUI on the nodes).
- This replaces the word "SPA" of ADR-0025 and the decision of question 10 (SvelteKit). Question 132.

## Consequences

- The build of the GUI is Go only: no `pnpm.fetchDeps`, no node in the devshell.
- The GUI and the TUI share the actions; a new action of the client library is soon in both.
- A strict Content Security Policy is simple.
- The interaction is less rich than an SPA: forms and pages, with small updates in JavaScript. Accepted.
- A later desktop app (Wails, plan 13) shows the same pages from the same local server. (Note 2026-12-02: the desktop
  app is `magrathea tray`, which opens these pages in the browser; ADR-0061, plan 37.)
- The browser tests use Chromium through `chromedp` from Go (plan 29).

## Related ideas

- IDEA-0017 (a desktop client app with a tray icon): the app opens the pages of the web GUI for the menus and the
  dialogs.
