# IDEA-0012: A token flow for the public key of an unmanaged device

- Status: New
- Date: 2026-11-26
- Related ADRs: ADR-0036 (makes it possible), ADR-0027 (the token rules of the enrollment apply)

## Idea

The user of an unmanaged device gives its public key with a join token, without the admin: for example on a page
of the web GUI (Phase 6), or with the CLI of another device of the user. Magrathea then gives the certificate
under the rules of the token (profile, approval mode).

## Reason

In release 0.9, the admin enters the public key (question 113). With many unmanaged devices, the admin is the
bottleneck.

## Notes

- The approval modes of the tokens (03) must apply; an unmanaged device must not get more than a managed one.
- The gate of ADR-0036 stays.
