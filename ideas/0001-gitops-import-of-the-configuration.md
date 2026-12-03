# IDEA-0001: GitOps import of the configuration

- Status: Parked
- Date: 2026-11-22
- Related ADRs: ADR-0021 (makes it easier: the export as text exists, and an import can be a change set)

## Idea

Import the configuration from a Git repository. Magrathea makes a change set from the difference between the
repository and the current revision. A human approves it in a Magrathea UI.

## Reason

Many teams manage infrastructure in Git. They want review in pull requests and a history in Git.

## Notes

- ADR-0021 and plan 11 already have the export as YAML. The import is "a later option" in plan 11.
- No automatic approval (plan 11). The import makes only proposals.
- Which source wins when an admin changes the configuration in a UI?
- IDEA-0034 (2026-12-03) extends this idea: the layers, `config plan` and `config propose`, the rules for
  deletions, the drift report and managed scopes.
