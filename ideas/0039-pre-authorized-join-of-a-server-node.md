# IDEA-0039: A join of a server node that the root authorized before the VM exists

- Status: New
- Date: 2026-12-04
- Related ADRs: ADR-0044 (the offline root: each new server node is a critical change with the root), ADR-0075 (the
  OpenTofu module keeps the human step), ADR-0002 (the secure option is the default)

## Idea

The offline root signs a bundle before the VM of a new server node exists, for example "one node with the name n4,
until a date". The VM gets the bundle through cloud-init (the OpenTofu module of plan 45) and joins without a
person. The bundle is valid once, for one name, and has an end.

## Reason

An automatic deployment (OpenTofu, plan 45) of a new server node today needs a human step: the VM makes its keys and
a request, and an admin adds the node with the offline root. A bundle that the root signed before would remove this
step.

## Notes

- Question 335 (2026-12-04): not in plan 45; the human step stays.
- This is a new way to admit a node: the approval does not contain the key of the node. A stolen bundle admits the
  node of the thief until the bundle is used or ends. The design needs a threat analysis (plan 39) and an ADR.
