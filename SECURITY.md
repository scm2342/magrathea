# Security policy

Magrathea is early software from one maintainer, without guarantees (refer to the [README](README.md)).

## Report a vulnerability

Send the report by email to **magrathea@sven.cc**. Do not open a public issue for a vulnerability.

Give the version (`magrathea version`), the component (agent, server node, edge, Android app, web GUI), the steps
to reproduce the problem, and its effect. A proof of concept helps.

## Supported versions

Only the last release gets security fixes. A fix comes in a new release (a patch release when possible); there is no
backport to older releases.

## Response

There is one maintainer, thus there is no promise of a response time.

## Verify a release

Each release file has a minisign signature with the key in `release/minisign.pub` (refer to
[release/README.md](release/README.md)).
