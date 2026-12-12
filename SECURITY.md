# Security policy

Magrathea is early software from one maintainer, without guarantees (refer to the [README](README.md)).

## Report a vulnerability

Use the private vulnerability report of GitHub (the tab **Security**, then **Report a vulnerability**), or send the
report by email to **magrathea@sven.cc**. Do not open a public issue for a vulnerability.

Give the version (`magrathea version`), the component (agent, server node, edge, Android app, web GUI), the steps
to reproduce the problem, and its effect. A proof of concept helps.

## Supported versions

Only the last release gets security fixes. A fix comes in a new release (a patch release when possible); there is no
backport to older releases.

## Response

There is one maintainer, thus there is no promise of a response time.

## How a report is handled (release 0.33)

These steps are the goal, not a promise:

1. **Receipt.** A short answer that the report arrived.
2. **Triage.** The maintainer reproduces the problem and rates it with the standard of the security rounds
   (`.claude/skills/security-round/classification.md`: the attacker, the property, the severity, the confidence).
   The report gets an ID of [plan 30](plans/30-security-fixes.md) (`S-<n>`), first only in a private copy.
3. **The fix.** A test that fails first, then the fix (`AGENTS.md`). The rules of the classification decide the
   release: a critical or high finding gets a patch release of the last release; a medium one comes with the next
   release.
4. **The release and the advisory.** The release notes and plan 30 describe the problem, the affected versions, the
   fix and what an admin must do (for example rotate a key, or update the edge first). The reporter is named when
   they want it.
5. **Disclosure.** After the release with the fix; the maintainer and the reporter agree on the date.

For an incident on your own network (a lost device, a compromised node), refer to the
[runbooks](doc/admin/runbooks.md).

## Verify a release

Each release file has a minisign signature with the key in `release/minisign.pub` (refer to
[release/README.md](release/README.md)). The apt and dnf repositories have a GPG signature with the key in
`release/repo-key.asc`; its fingerprint is in [the installation](doc/installation.md).

When a release key is lost or compromised, a notice in this file and in `CHANGELOG.md` names the key, the date from
which it is not trusted, and the new key with its fingerprint.
