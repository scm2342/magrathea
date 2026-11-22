# ADR-0031: Ideas register

- Status: Accepted
- Date: 2026-11-22

## Context

During the planning, we find ideas that we do not want to do now. We must not forget them. But an idea must not
influence a decision without a record. When we make a decision, we must know if it makes a later idea easier,
more difficult or impossible.

## Decision

- Keep ideas in `ideas/`, one file for each idea, with the template `ideas/template.md`.
- Status values: New, Parked, Promoted, Rejected.
- An idea does not influence an ADR implicitly. An ADR decides only from its own context.
- Each new ADR has the section "Related ideas". It names each related idea and the effect of the decision on
  it. If there is no relation, it says "None".
- Each idea lists its related ADRs. The two lists must agree.
- For the ADRs before this ADR, the idea files record the relations.
- To start work on an idea, write an ADR or add it to the roadmap. Then the idea gets the status Promoted.

## Consequences

- Ideas stay visible, and we can see the effect of each ADR on future work.
- One more section in each ADR and one more list to keep up to date.
- `adr/template.md` gets the section "Related ideas".

## Related ideas

None. This ADR makes the register.
