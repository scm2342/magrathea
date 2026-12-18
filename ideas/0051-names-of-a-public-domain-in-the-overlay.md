# IDEA-0051: Names of a public domain in the overlay (more zones)

- Status: New
- Date: 2026-12-18
- Related ADRs: ADR-0091 (no change: it keeps the names of a publication in the zone of the network), ADR-0092 (no
  change: with a public CA, no root certificate goes to the devices), ADR-0027 (makes it more difficult: the rules
  against name squatting must apply to each zone)

## Idea

A network gets more zones (plan 10 has this as a possible function; it is not built). A zone can be a domain that
the organization owns in the public DNS, for example `apps.example.org`. The devices resolve its names from the
overlay; the public DNS has only the TXT records for ACME. Then cert-manager gets certificates of a public CA with
DNS-01 for the web sites of the overlay, and no device needs a root certificate.

## Reason

A network with a zone such as `acme.internal` can not get a certificate of a public CA. Today such a network needs
a private CA and the root certificate on each device (plans 59 and 60). A network whose zone is below a public
domain does not need this idea.

## Notes

- The owner decided on 2026-12-18 (question 500) that plans 59 and 60 do not include it.
- Each platform sets the split DNS for the zone (systemd-resolved, NetworkManager, `/etc/resolver`, the NRPT,
  Android, `unbound`): more zones change all of them.
- The scope of a cluster (plan 56 §4, plan 59 §3.5) is relative to one zone. More zones need a zone in each pattern.
- The names of the certificates are public in the Certificate Transparency logs. A wildcard certificate hides them.
- A public name that resolves to an overlay address only in the overlay: a device outside the overlay gets no
  answer or another answer. The documentation must say this.
