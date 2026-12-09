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

The MCP tools `export_config` and `plan_config` give the same results. `export_config` shows the document only when
`magrathea mcp` runs with `-show names`.
