# ADR-0002: Design priorities

- Status: Accepted
- Date: 2026-11-22

## Context

Magrathea manages the PKI and the firewall policy of a full Nebula fleet. An error in Magrathea has an effect on
all hosts. Magrathea must also be as resilient as Nebula.

## Decision

Use this order for all design decisions:

1. Security and resilience (equal priority)
2. Ease of use (very close to priority 1)
3. All other properties

Rules for conflicts:
- Resilience must not need a weaker security property.
- If security and resilience conflict, the default is the secure option. The admin can select the resilient
  option explicitly. The documentation tells the risk.
- Ease of use must not decrease security or resilience. Make the secure and resilient path the easy path.

## Consequences

- Some functions take more time to develop, for example the per-node CA (ADR-0006) and the two-process model
  (ADR-0009).
- Each conflict between security and resilience must be documented, with its default.
