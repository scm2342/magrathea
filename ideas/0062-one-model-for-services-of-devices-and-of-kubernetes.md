# IDEA-0062: One model for the services of devices and the publications of Kubernetes

- Status: New
- Date: 2026-12-25
- Related ADRs: ADR-0085 (makes it more difficult: a publication has its own objects, a proxy device and the meaning
  of `any`; one model needs a change of this decision), ADR-0093 (makes it more difficult: a service identity has no
  signing key and `to any` does not reach it; one model needs a change of this decision), ADR-0095 (makes part 2 more
  difficult: decision 2 gives the identity only to a unix socket backend), ADR-0097 (makes it easier: the same
  callers, the same table, the same permission field and one documentation page exist)

## Idea

The services of a device (plan 61) and the Kubernetes publications (plan 56) are the same concept with two object
models. Plan 66 makes the identity of the caller one concept. Three later steps:

1. **One read view** (size M, no change of an ADR): `admin service list` and the page Services show both kinds, with
   a column for the publisher. The documentation explains the offer and the namespace entry as one concept (the scope
   of a publisher), and the approval modes get the same words (`approval: admin|none` and `publish: auto|approval`).
2. **The signed proof for a TCP backend of a device service** (size M, a decision of the owner on ADR-0095 decision 2
   and on the signing key of ADR-0093): a container on a host that can not use a unix socket gets `0xE1` as in
   Kubernetes. The format of plan 66 §5 uses the generic field `service` for this reason.
   **Planned for release 0.57 (the owner, 2026-12-27):** plan 71, ADR-0101. Implemented on 2026-12-28.
3. **One object model** (size L, a decision of the owner on ADR-0085 and ADR-0093): a Kubernetes publication is a
   service whose publisher is a cluster; a namespace entry is an offer; one command tree `admin service`. The real
   differences stay: the proxy is a device with a signing key. An equal meaning of `any` is an incompatible change of
   the policy (plan 17).

## Reason

The owner wants the two kinds to use the same concepts in most cases (2026-12-25). Two command trees, two approval
words and two documentation pages for one concept make the product harder to learn.

## Notes

- The consistency review of plan 66 (C findings, plan 66 §13) has the table of the concepts.
- Step 1 can come in any release; steps 2 and 3 need a design and a decision of the owner first.
