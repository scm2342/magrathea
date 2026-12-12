# IDEA-0019: Keep the invitation through the installation from an app store

- Status: New
- Date: 2026-11-29
- Related ADRs: ADR-0019 (one join URL for the installation and the onboarding: after the installation, the user
  opens the same link again; this idea removes that step), ADR-0011 (Google Play and iOS are delayed: the idea
  depends on Google Play), ADR-0039 (the Android app has no Google Play services and only free libraries: more
  difficult, the function can only be in a build for Google Play), ADR-0024 (no custom URL scheme, and each
  external service is optional: the idea must stay optional), ADR-0027 (the client never enrolls automatically from
  a link: the idea must keep the confirmation screen)
- Also related: ADR-0054 (the edge serves the invitation link without a token)

## Idea

An invitation link without a token names a network (the Phase 7 design: `https://join.example.org/n/prod/j`). A user
without the app goes from the landing page to the app store. Give the name of the network to the store link (on
Android: the install referrer of Google Play). After the installation, the app reads it at its first start and
shows the confirmation screen of this network. The user does not open the link a second time and does not type
the domain.

## Reason

A person who gets an invitation and has no app has one step less. This helps organizations that invite many
persons who do not know Magrathea.

## Notes

- **Never a token.** The value goes through the app store and can be in logs. It has only the domain or the name
  of the network, which are not secrets. An invitation with a token (a local user) does not use this function.
- **An attacker can make such a store link.** The new app then proposes the network of the attacker. The rule
  that exists is the protection: the app never enrolls automatically, and the confirmation screen shows the
  domain, the fingerprint and the effects (for example "This network sends all your internet traffic through
  …"). The value only fills in the network.
- Android: only for an installation from Google Play. The builds for F-Droid and the APK of the release do not
  have it (ADR-0039).
- iOS: there is no equal function that we trust. The user opens the link again.
- Desktop: no function of this type. The landing page shows the command `magrathea join <domain>/<network>` and
  can give a join file without a token.
- The gain is small: without this idea, the user opens the same link again, or types the domain.
- Not part of this idea, and rejected in the design of Phase 7 (the user, 2026-11-29): a list of networks that
  depends on the permissions of the user. It needs a login for the full organization and a decision outside the
  networks. The invitation names the network, and the app portal of the IdP can show the links of the networks of
  a user.
