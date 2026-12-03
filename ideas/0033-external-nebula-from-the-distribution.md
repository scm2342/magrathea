# IDEA-0033: Nebula from the distribution (the external mode)

- Status: New
- Date: 2026-12-03
- Related ADRs: ADR-0009 (the agent controls Nebula only through its control socket), ADR-0040 (the patches of
  Nebula), ADR-0062 (the sealed device keys)

## Idea

The admin of a host selects the `nebula` binary of the distribution instead of the bundled, patched Nebula
(`magrathea nebula`). The agent checks a minimum version and warns; the posture report shows "external, without the
patches"; a setting of the network can refuse such devices (question 304).

## Reason

Updates of Nebula from the package manager of the distribution, without a new release of Magrathea. It was an item of
Phase 8 (plan 05) until 2026-12-03.

## Notes

- The owner moved it out of Phase 8 on 2026-12-03 (question 305): the packages contain the bundled Nebula, and the
  releases of Magrathea follow Nebula (`third_party/README.md`).
- The agent needs the control socket of Nebula 1.12 (`local_api`, ADR-0009). On 2026-12-03 (Repology) the
  distributions had older versions: Debian 13 1.9.3, Ubuntu 24.04 1.6.1, Fedora 43 1.10.3, Alpine 3.23 1.9.7.
- The external Nebula does not have the patches (ADR-0040, for example the conntrack fix), can not read the sealed
  key (plain key files, ADR-0062), and does not set the overlay DNS in systemd-resolved (the agent must do it).
