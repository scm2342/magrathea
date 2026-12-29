# IDEA-0072: A cleanup release without the compatibility with old releases

- Status: New
- Date: 2026-12-29
- Related ADRs: ADR-0097 (the signed header: its old version 2 is one of the items)

## Idea

Make one of the next releases a cleanup release. It removes the code that only keeps the compatibility with old
releases, and it refactors the parts that became complex. Each removal is a documented break: the CHANGELOG gives the
minimum release of the server nodes, the devices and the backends, and the order of the update.

Collect the items here until the release starts:

1. The signed header of the identity of the caller (pkg/serviceid, pkg/serviceid/signed): the readers still accept
   the value of TLV `0xE0` with `"v":2` from a proxy of release 0.57 (`serviceid.VersionSigned`, `parseValue`,
   `Identity.Attributable`). The documentation of release 0.58 already says that a mix of the versions is not
   supported. Remove the acceptance, and refuse `"v":2` as `bad-header` with a detail that names the old proxy.
   Correct the comments that still say "version 2" (`pkg/serviceid/signed/signed.go`, the package comment and
   `Verify`; `internal/overlayproxy/overlayproxy.go`, the field `Signed`; `internal/overlayproxy/signed_test.go`).
   **Done in release 0.59** (plan 74 step c, the scope of 0.59 that the owner agreed on 2026-12-29).
2. The bundle field `ServiceConfig.signed_service` (plan 74 step b): the agents of release 0.59 read only
   `identity_name`; the server nodes still write `signed_service`, because the agents of release 0.58 need it for the
   signed identity (the server nodes update first, the devices after them). Remove it, and reserve the field number,
   when the oldest supported agent is 0.59 (release 0.60 or later). Then also the fallback to `signed_service` of the
   local API in `cmd/magrathea/servicesidentity.go`.

## Reason

Each compatibility path is code that the tests and the security reviews must cover, and that a reader of the code
must understand. The network has few users now, so a break costs less now than later.

## Notes

- Find more items before the release: the feature gates whose features all supported releases have, the fallbacks
  for older server nodes and agents, the old fields of the wire formats and of the state.
- The upgrade test rotation and the frozen store schema must show the new minimum release.
- A break of the state or of a wire format needs `!` in the commit subject and `BREAKING CHANGE:` in the body.
