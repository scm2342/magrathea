# IDEA-0003: Group check for lighthouse queries (upstream Nebula)

- Status: Parked
- Date: 2026-11-22
- Related ADRs: ADR-0027 (accepts the leak as a risk; this idea removes it)

## Idea

Propose a change to upstream Nebula: a lighthouse answers host queries only from peers with permitted groups.
Example: a peer with only `mg:bootstrap` cannot query hosts other than the Magrathea nodes.

## Reason

Today, a device with only a bootstrap certificate can learn the underlay addresses of all hosts (plan 02, open
question 38).

## Notes

- Magrathea does not fork Nebula (plan 01, non-goals). Thus, this needs upstream acceptance.
- Relay use possibly needs the same check.
