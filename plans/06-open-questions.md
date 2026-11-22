# 06 – Open questions

1. ~~Language~~: **Decision: Go.**
2. **Default outage budget**: Is 3 days for laptops and 7 days for servers correct (refer to 08)? A longer budget
   gives more resilience. A shorter budget gives faster revocation through expiry.
3. **Bootstrap path**: Do we accept "bootstrap certificate through Nebula + public HTTPS as the last fallback"?
   Or is the public endpoint optional, with enrollment only on a separate public host? **Partly decided
   (ADR-0024):** the endpoint does not need a public certificate or the internet. It must be reachable from new
   devices.
4. **Must each lighthouse run Magrathea?** Or can the admin put Magrathea on other hosts, with the lighthouses
   as the default?
5. **Offline root key**: Is it mandatory, optional, or not in v1? It prevents the join of an unauthorized node.
   But it adds work for the admin. **Recommendation (security first): mandatory.** `server init` makes it and
   tells the admin to keep it offline (for example, on a hardware key). It is necessary only to add or remove
   nodes.
6. **More than one network for each cluster** in v1? Or only one network at the start?
7. **Outbound firewall**: Do we keep the Nebula convention ("outbound any")? Or do we also make strict outbound
   rules?
8. ~~Local users~~: **Decision:** local users are a full function (password, TOTP, passkeys). OIDC is optional
   (ADR-0026).
9. **Android scope**: Only a client at the start? Or also approver and admin functions?
10. **Web frontend**: SvelteKit or React? Or htmx + server templates, because they are simpler? The local web
    server (ADR-0025) makes htmx possible. But a later desktop app (Wails) and the Android app cannot use
    server templates directly.
11. **License**: Nebula uses MIT. Do we use MIT/Apache-2.0, or AGPL?
12. **Names in certificates**: Is the certificate `name` `<user>/<device>` or the FQDN of the device? The
    lighthouse DNS of Nebula uses this name.
13. **Storage**: hashicorp/raft + SQLite state machine (proposal, refer to 07), or embedded etcd?
14. **`max_replica_staleness`**: This is a conflict between security and resilience. Refer to 08, G3.
    **Recommendation:** default on, with a long value (for example, equal to the outage budget B). Thus, a
    node that is isolated for a long time stops new issues of revoked devices. Normal outages do not have an
    effect.
15. **Enrollment without quorum**: Do we accept it for profile tokens and OIDC, with IP pool leases? Refer to 07.
16. ~~Signing accounts~~: **Decision:** plan these platforms, but delay them until the purchase (refer to 09,
    ADR-0011).
17. **Repository hosting**: **Decision:** a hosted service at a later stage (ADR-0012). Open: which service?
18. **Self-update from the cluster** (refer to 09): Do we want it for tarball installations? **Recommendation:**
    only if the offline root key or the release key signs the binaries. A compromised node must not be able to
    send code to the fleet. If this is too difficult, do not include self-update.
19. **Order of the stage 3 platforms**: macOS, Windows, FreeBSD, OpenBSD, NetBSD, iOS. Which order? Refer to 09
    and ADR-0013.
20. **Default overlay DNS zone**: `<network>.internal`, or a subdomain of a domain of the organization?
21. **Kill switch default** for `default-on` exit nodes: off (ease of use) or on?
22. **Override rules**: Are the defaults in 10 correct? Must the admin be able to set `simple` for DNS?
23. **MDM**: Which platform first, when we start the investigation?
24. **Desktop URL handler**: Do we register a URL handler on desktops, so that a join link opens the agent? This
    needs a local privileged action (for example, polkit). Or do we keep the command on the landing page?
25. **Join host**: Does each organization use its own join host? Or do we also offer a public landing page
    (static, the token stays in the fragment)? A public page adds a central dependency. **Partly decided
    (ADR-0024):** the join host is optional. Without it, use a file or an `MGJ1:` QR code. Open: do we also
    offer a central page?
26. **Risk classes**: Are the default approval rules in 11 correct? Do we permit auto-approval for some
    operation classes (default: no)?
27. **MCP over the public endpoint**: Only through Nebula (default), or also public, if the admin selects it?
28. **MCP data minimization**: Which fields does the MCP server hide by default (email addresses, underlay IPs)?
29. **Debug mode for service devices**: May the admin enable it without a human, if the profile permits it?
30. **Metrics for each device** on the servers: off by default (cardinality)? For which fleet size is "on"
    acceptable?
31. **Telemetry of service devices**: Is "export through OTLP if the profile permits it" sufficient?
32. **Pins**: Do the pins contain the TLS keys of all server nodes, or only the key of the offline cluster root?
    The root key is stable, but it needs the offline root (question 5). Refer to ADR-0024.
33. **Security keys in the TUI and the CLI**: CTAP through USB HID usually needs cgo (libfido2). Do we use a
    pure-Go HID implementation, only on Linux? Or only password + TOTP in the TUI?
34. **Passkeys with the RP ID `localhost`**: Are the mitigations in 13 sufficient? Or do we permit passkeys only
    for the web GUI on the nodes with a real domain?
35. **Desktop apps**: Wails with the same SPA, or a native toolkit? When?
36. **Push without Google**: Do we support UnifiedPush for Android (for example, for F-Droid users)?
