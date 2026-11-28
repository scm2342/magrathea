# ADR-0045: The CA keys of a node are in a separate signer process

- Status: Superseded by ADR-0049
- Date: 2026-11-27

## Context

The security review of release 0.11.0 (findings F12 and F29, plan 30) showed: the CA key of each node is a plain file
of the process that parses the input of the network (the API, the cluster connections). One file read gives a key
that signs certificates for each name and each group. The systemd units have almost no sandbox. ADR-0009 has two
processes (the control plane and Nebula); it does not separate the keys.

## Decision

- `magrathea signer` is a third process on a server node, with its own system user and a Unix socket that only the
  user of `magrathea server` can use. It has the CA key and the node key; `magrathea server` has no key file.
- The keys are in systemd credentials (`LoadCredentialEncrypted`): sealed with the TPM when the host has one, else
  with the host key of systemd. Without systemd (a lab), a file of the signer user.
- The signer signs only requests in fixed formats (a certificate, a manifest signature, an attestation, a session),
  and it writes each certificate into its own issue log; the node replicates the log (ADR-0027, item 1).
- All units get a sandbox (`ProtectSystem`, `ProtectHome`, `NoNewPrivileges`, `PrivateTmp`, the capabilities, a
  system call filter); the helpers are called with full paths.

## Consequences

- A compromised API process can still ask the signer to sign, but it can not copy the keys; the issue log of the
  signer shows each certificate.
- One more process and user on each server node (`contrib/`, the NixOS module, `magrathea install`).
- Extends ADR-0009 (two processes become three on a server node; devices are not affected). Plans 02, 09, 30 follow.

## Related ideas

IDEA-0004 (constrained node CAs) limits what a signed certificate can have; it is not a condition of this ADR.
