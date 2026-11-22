# ADR-0001: Record architecture decisions

- Status: Accepted
- Date: 2026-11-22

## Context

We make many decisions about the architecture. Later contributors must know the reasons for these decisions.
The plans in `plans/` describe the current design. They do not keep the history of the decisions.

## Decision

Record each important decision as an Architecture Decision Record (ADR) in `adr/`.

- Use the template in `adr/template.md`.
- Give each ADR a number with four digits. Do not use a number again.
- Do not change the decision in an accepted ADR. To change a decision, write a new ADR. Then set the status of
  the old ADR to "Superseded by ADR-NNNN".
- Status values: Proposed, Accepted, Rejected, Deprecated, Superseded.
- Write the ADRs in ASD-STE100 (ADR-0003).

## Consequences

- The history of the decisions stays in the repository.
- The plans can refer to ADRs. Thus, the plans stay short.
