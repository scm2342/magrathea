# ADR-0049: The signer process keeps the keys of the node encrypted with a wrapping key

- Status: Accepted
- Date: 2026-11-28
- Supersedes: ADR-0045

## Context

ADR-0045 (findings F12 and F29 of the security review, plan 30) moved the keys of a server node into a separate
signer process and put them into systemd credentials. Since then, ADR-0047 and ADR-0048 rotate the CA and the node
keys while the node runs; only root can seal a new systemd credential, and no process of Magrathea runs as root.
Questions 162 and 163 decided the change.

## Decision

- `magrathea signer` is a third process on a server node, with its own system user and a Unix socket that only the
  user of `magrathea server` can use. It has the CA keys (the current, the next and a proposed CA), the node key and
  the vote key, also the next keys of a rotation; `magrathea server` has no key file.
- One systemd credential holds a wrapping key (`LoadCredentialEncrypted`): sealed with the TPM when the host has
  one, else with the host key of systemd; `magrathea install -server` and the NixOS module make it. The signer
  encrypts each key file with it (AES-256-GCM, the file name in the additional data), also each new key of a
  rotation. Without systemd (a lab), the wrapping key is a file of the signer user.
- The signer signs only requests in fixed formats (question 163): the purposes of the node key and of the vote key,
  and certificates that it makes itself from a request (it checks the CA, the lifetime and the format). It writes
  each certificate into its own issue log; the node replicates the log (ADR-0027, item 1). It does not check the
  state: the server does.
- All units have a sandbox, and the helpers are found with full paths (F29; done before this ADR).

## Consequences

- A compromised API process can ask the signer to sign, but it can not copy the keys; the issue log of the signer
  shows each certificate. A copy of the data directory gives no key without the TPM or the host.
- The rotations of ADR-0047 and ADR-0048 work without root.
- One more process and user on each server node (`contrib/`, the NixOS module, `magrathea install`); a migration
  encrypts the key files of an existing node at the first start of the signer.
- Extends ADR-0009 (two processes become three on a server node; devices are not affected). Plans 02, 09, 30 follow.

## Related ideas

IDEA-0004 (constrained node CAs) limits what a signed certificate can have; it is not a condition of this ADR.
