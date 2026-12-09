# The network configuration as a document

`magrathea config export` writes the network configuration as one YAML document: the policy, the groups and their
users, the profiles, the DNS records, the routes, the exit nodes and their offers, the client settings of the network,
the profiles and the groups, the settings of the server nodes as participants, the identity providers, the identity
rules and the network options. You can keep the document in git, to see what changed and when.

```sh
magrathea config export -out home.yaml               # all object types
magrathea config export -types policy,groups         # only some object types
```

- The roles `owner`, `admin`, `approver` and `viewer` can export.
- The document names each object (a group, a device, a server node, an identity provider), never by its ID. Users
  and devices are not objects of the document: it names them, but it does not make them.
- The document has no secret. A client secret of an identity provider is only a reference
  (`secret: {ref: idp/<name>/<kind>}`).
- The memberships have the logins of the users: treat the file as personal data. `-out` writes it with the mode
  0600.
- The form is canonical: the same configuration always gives the same bytes. The command prints the revision and the
  SHA-256 of the document (the document hash) on the standard error.
- A value that is the default of its setting is not in the document (for example the claims of an identity provider,
  or its refresh interval of 1 hour). Each network option is in the document.
- Durations have one unit: `d`, `h`, `m`, `s` or `ms`, for example `30d`. `-1ms` means "off" or "unlimited", as the
  setting says.

## The plan of a document

`magrathea config plan` compares a document with the network and shows what it would change. It changes nothing.

```sh
magrathea config plan home.yaml
magrathea config plan -detailed-exitcode home.yaml   # the exit code 0: no change, 2: changes, 1: an error
```

- With `-detailed-exitcode`, a missing file is the exit code 1; an unknown flag stops the command before it with the
  exit code 2 (as each command): a CI job checks the flags with a run without `-detailed-exitcode` first.
- The output has the base revision, the document hash, one line for each change (`+` new, `~` changed, `-` deleted)
  and the review of the change: the risk class and the effects, as for each change set
  ([Changes and audit](changes.md)). The review needs the role `owner` or `admin`; for the other roles, a warning says
  that there is no review.
- The document controls only the object types that it has. An object type that is not in the document does not change.
  An object type with an empty value (for example `routes: {}`) deletes all its objects.
- A profile, a server node and a network option that are not in the document stay as they are (they have no
  deletion). A warning names the profiles and the server nodes.
- The users and the devices are not made or deleted by a document. A login, a device or a server node that the network
  does not have is an error. The devices in a group stay members: the document has only the users of a group.
- The members of a group that an identity provider manages come from the identity provider: such a group has no
  entry in `memberships`.
- A client secret of an identity provider stays as it is with its reference. A reference to a secret that the network
  does not have yet is an error.
- The plan calculates the operations on the server node. When the network changes during the plan, the command fails:
  plan again.

## Propose a document

`magrathea config propose` makes a change set of a document: the plan, then a proposal that the author signs. The
change goes through the review and the approvals of its risk class, as each change set
([Changes and audit](changes.md)). The roles `owner` and `admin` can propose.

```sh
magrathea config propose home.yaml                     # it waits for the approval
magrathea config propose -approve home.yaml            # approve it at once, with the step-up for this change set
magrathea config propose -wait 10m home.yaml           # wait for the result (the exit codes below)
magrathea config propose -secret idp/corp/web=web.secret home.yaml   # a new client secret
```

- The origin of the change set is `config: <commit>`: the git commit of the folder of the file (`git rev-parse
  HEAD`), with `+dirty` when the file has changes that are not committed. `-commit` sets it. The review shows the
  origin; nobody verifies it.
- The approval of a proposal with an origin needs a step-up for this change set (the password and the TOTP code):
  `magrathea change approve <ID>`, or `-approve` in the same command.
- The server nodes check the document again: the state after the change must be the document. When the network
  changed after the plan, the change set is refused: plan and propose again. The same document on the same revision
  gives the same change set again (for example after a timeout).
- `-replace` withdraws your older open proposals of documents first.
- `-wait` waits for the result, at most for the duration. The exit codes: 0 applied, 3 rejected or expired, 4 in
  conflict (another change came first: plan and propose again), 5 the time ended.
- `-secret <reference>=<file>` gives a new client secret of an identity provider. The command seals it on your machine
  with the credential key of the network; the secret is never in the document and never in the plan. A document with a
  reference to a secret that the network does not have needs `-secret`.
- In a group, the devices stay members: a document changes only the users of a group.
- Withdraw a proposal: `magrathea change reject <ID>`.
- A document that deletes is at least the risk class medium. Five or more deletions (also users that leave a group),
  or the deletion of all objects of a type, make it high: with two or more owners or admins, a second person
  approves.

## The drift

`magrathea config status` shows, for each object type with an applied document, the revision, the origin and the
hash of the last document, and the drift: the changes since the document that did not come from a document (a change
in the CLI, the TUI, the web GUI or MCP, a rollback, or an event). It lists these changes and the revisions with their
author and time. `config plan` shows the drift of the object types of the document too. A change in a frontend stays
permitted; the drift only makes it visible.

The MCP tools `export_config`, `plan_config` and `config_status` give the same results. `export_config` shows the
document only when `magrathea mcp` runs with `-show names`.
