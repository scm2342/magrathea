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
   **Inconsistency:** ADR-0006 (Proposed) says "mandatory". 02 and 05 (Phase 3) say "optional". Without the root,
   the agents trust the cluster manifest only through trust on first use (refer to question 37).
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

## Questions from the concept review (2026-11-22)

The security review added these questions. The security fixes are in ADR-0027. Each question names the document
with the context.

### Security

37. **Trust anchor without the offline root** (02, 03): The client keeps the network fingerprint from the
    descriptor. What is the fingerprint exactly: the key that signs the descriptors and manifests, or a hash of
    the first CA bundle? Which key signs the manifest without an offline root, and how does it change when that
    node goes away? How does a client that joins through `.well-known` (no signed descriptor) get the anchor?
38. **Lighthouse queries from quarantined devices** (02): Nebula lighthouses answer host queries without a
    firewall check. A device with only `mg:bootstrap` can thus learn the underlay addresses of all hosts. Do we
    accept this? Alternatives: separate lighthouses for bootstrap devices, or a change in upstream Nebula.
39. **Device signing key** (02): An X25519 Nebula key cannot sign. Do we use a separate Ed25519 key (proposal),
    or only P-256 certificates (one key for ECDH and ECDSA)? Where is each key on Android (the Nebula key must be
    in process memory)? The Phase 7 item "Nebula key in the Android Keystore" is possibly not feasible.
40. **App Links for join hosts of organizations** (03): App Links need the host name in the app manifest. Do we
    operate a central join host (refer to question 25) for direct app opening? Or do we accept the "Continue in
    app" button for all other hosts?
41. **Credentials on non-voters** (07, 13): Each node has the TOTP seeds and the password hashes. Many small
    lighthouses (non-voters) thus increase the attack surface. Do non-voters get a replica without credentials
    (for example, encrypted with a key that only voters have)? Or must each node have the same protection?
42. **Upgrades and revocation** (08): A node that cannot apply a new command type stops at that index. It
    continues to renew, but it does not see later revocations. Is `max_replica_staleness` sufficient? Or does the
    node stop renewals immediately when it cannot apply a command?
43. **Zone view for each host** (10): Is a filtered zone (only reachable hosts) the default? What about admin
    records and names that a user needs before a policy permits access?
44. **Traffic from site networks into the overlay** (10): Do we permit it at all with real routing? If yes, how
    does the admin give these hosts groups that are different from the gateway groups?
45. **Remote MCP and bearer tokens** (11): OAuth access tokens are not bound to the device key. Do we use DPoP? Do
    we permit Streamable HTTP without a browser-trusted certificate (many MCP clients refuse it)?
46. **Four-eyes roles** (11): Which roles count as "admin" for four-eyes: `owner`, `admin`, `approver`? Can an
    `approver` approve high-risk changes?
47. **Devices with more than one user** (13): Who owns the device? Can each local user log in with a different
    Magrathea user? Which user does a debug-mode request go to?
48. **Rate limits and lockout** (02): Lockout after N failures makes a denial of service against a known user
    possible. Do we use only delays, or also lockout? Which values?

### Unclear parts of the concept

49. **Bootstrap certificate renewal** (02): When does the agent renew the bootstrap certificate? Which lifetime
    is the default (90 or 365 days)? Is it renewed for a suspended device? Does the device keep the old
    bootstrap certificate after a renewal?
50. **Rotation of the device keys** (01, 02): The identity key has a long life and never changes. How does a
    device change its keys (for example, after a suspected compromise) without a new enrollment? Does the IP
    stay the same?
51. **Lifetime and rotation of node CAs** (02, 08): Which lifetime do node CAs have? Who starts a CA rotation:
    the node automatically or the admin? 08 says "add the new CA one lifetime L before removal". Which L, when
    profiles have different B values?
52. **Certificates of server nodes** (08): "No limit" is not a Nebula value. Which lifetime does a node give to
    its own certificate, and when does it renew it?
53. **Sessions in the cluster** (07, 13): The session cache is in memory on one node. Is a session valid on all
    nodes? Can a user log in without quorum? TOTP replay protection needs a write: does a TOTP login thus need
    quorum?
54. **Life of pending and quarantined devices** (03): When does a pending or quarantined device expire? When
    does Magrathea reclaim its IP?
55. **`auto-restricted`** (03): The example group `mg:new-device` gives "only internet and DNS". Internet through
    which exit node? Does Magrathea make these rules, or must the admin write them?
56. **CA bundle size** (02, 07): Each node has a CA. Do non-voters also have a CA? With many small lighthouses,
    the bundle and the blocklist become large. Is there a maximum?
57. **IP allocation** (07): How large is a pool lease? What happens with a burst of enrollments (autoscaling)
    without quorum, when the pool is empty? How does allocation work for IPv6 and v2 certificates with more than
    one network?
58. **Clock source of the nodes** (08): Nodes issue certificates with their local time. Does a node refuse to
    issue when its clock is not synchronized?
59. **Audit log retention** (11, 12): How long does Magrathea keep audit logs and issue logs? The audit log has
    personal data. Which retention is the default?
60. **Phase 1 scope** (05): Phase 1 contains many large parts (Raft, compiler with reachability diff, DNS, local
    users with TOTP, change sets, MCP with OAuth 2.1, debug mode, monitoring). Which parts can move to a later
    phase?
61. **Policy language** (02): The grammar, the selectors (for example, `user:`, `device:`, tags), the protocol
    syntax and the order of evaluation are not defined. Is `any` the same as Nebula `any`? Are deny rules
    possible (Nebula has only allow rules)?
62. **Approval of a new device by the user** (03, 11): Can a user approve the own pending devices, or only an
    approver? The risk class table says "approve a pending device" is `medium` (the user with step-up).

