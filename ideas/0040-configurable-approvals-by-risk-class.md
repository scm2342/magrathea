# IDEA-0040: Configurable approvals for each risk class, as a ratchet

- Status: Promoted to plan 50 / ADR-0079
- Date: 2026-12-05
- Related ADRs: ADR-0035 (break-glass), ADR-0074 (the waiting time of a backup target), ADR-0002

## Idea

The owners set for each risk class (low, medium, high, critical) what a change set needs: the step-up, the number of
approvers, their role. A stronger requirement is easy to set; a weaker requirement is difficult (a ratchet).

## Reason

The rules of each class are fixed in the code today, with some special settings (the passkey for critical changes, a
step-up for each change, the owner rule). An organization with more people wants more eyes on more classes. One table
replaces the special settings.

## Notes

The owner gave the idea on 2026-12-05; plan 50 is the design.
