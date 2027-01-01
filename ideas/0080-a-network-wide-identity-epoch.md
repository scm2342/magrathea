# IDEA-0080: An identity epoch for the whole network

- Status: New
- Date: 2027-01-01
- Related ADRs: ADR-0104 (makes it possible: the identity epoch of a group; this idea extends it to the whole
  network)

## Idea

ADR-0104 gives an identity epoch only for a group: after a mass removal of a group, the devices that keep the group
get `mg:epoch-<N>`, and one entry replaces the rows of the group. A mass reduction of whole devices has no such entry:
for example a deadline of a required document restricts many devices, many devices lapse after a holiday, or a short
key rotation gives many devices a new key. Then the rows of a service can go over the limit, and the identity of the
service waits (`waits: limit`) until the reductions end (approximately 3 days with the defaults).

An epoch for the whole network: each active device with an agent gets a new epoch, and the configuration has one
entry "a certificate gives an identity only with a row or with an epoch of N or more". The rows of the whole-device
reductions before the epoch are not necessary any more.

## Reason

Without it, a mass reduction of whole devices stops the identity of the caller for each large service for days. The
alert and the runbook of the limit tell the admin, but the admin can only make the audience smaller or wait.

## Notes

- The cost: each device with an agent renews (with a random delay), and the voters sign each entitlement again: the
  estimate of ADR-0104 for 20,000 devices is approximately 19 MB of Raft log and approximately 33 renewals a second for
  10 minutes.
- Unmanaged devices, server nodes, Kubernetes proxies and instances of a workload class get no epoch (question 653):
  they keep their rows.
- The owner decided on 2027-01-01 (question 661) that this is not part of plan 77.
