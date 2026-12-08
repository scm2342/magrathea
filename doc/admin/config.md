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

The MCP tool `export_config` gives the same document, but only when `magrathea mcp` runs with `-show names`.
