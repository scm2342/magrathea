# ADR-0079: Approval requirements for each risk class, as a ratchet

- Status: Proposed
- Date: 2026-12-05

## Context

The approvals of a change set are fixed for each risk class (plan 19): the author, a step-up, and a second owner or
admin for high and critical. Some settings make them stronger (`auth step-up-critical`, `auth step-up-each-change`,
the owner rule). An organization with more people wants more eyes on more classes (IDEA-0040). A weaker rule must be
difficult: an attacker with the accounts of one or two admins must not make the rules weak first.

## Decision

Plan 50:

- The owners set for each risk class a requirement: the step-up, the number of approvers (0 to 2), their role, the
  step-up of the approvers. The rules of today are the floor. A higher class is never weaker than a lower class.
- **Up:** a stronger or equal table is a critical change under the requirement of before. It applies at once.
- **Down** (question 398, the owner): a lowering is a critical change under the requirement of before, then it waits
  72 hours (the time of the voters). All owners and admins see a notice, and each one of them can cancel it alone.
  Break-glass does not remove the waiting time.
- **Guards:** the FSM refuses a table that the network can not satisfy, and a change of the users that makes a class
  not satisfiable. Break-glass stays the way out.

## Consequences

- A5 (one or two owners or admins that are not honest): they can not make the rules weak without a notice to all and
  72 hours for one other person to stop it. Plan 39 gets the control.
- A lowering in an emergency takes 72 hours; the way out of a lock-out is break-glass for the approvals of a change,
  not a lowering.
- One table replaces the special settings; the old commands set the table.
- The FSM, the review texts of all frontends and the gate `check/approval-requirements` change.

## Related ideas

IDEA-0040 (promoted to plan 50).
