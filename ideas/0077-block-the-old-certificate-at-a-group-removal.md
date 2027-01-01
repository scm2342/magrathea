# IDEA-0077: Block the old certificate at each removal of a group

- Status: New
- Date: 2027-01-01
- Related ADRs: ADR-0104 (makes it less necessary: the rows of the changed callers already remove the group from
  the identity), ADR-0002 (a conflict of security and resilience)

## Idea

When a device loses a group (a membership, a group of its profile, a group of its owner), the server nodes put its
old certificates on the blocklist of all hosts. The blocklist already does this for an unmanaged certificate with a
group that the device no longer has. The agent renews at once (a change of `cert_groups` starts a renewal) and uses
its bootstrap certificate as the fallback.

## Reason

Today the firewall of a host trusts the old certificate until it expires (approximately 32 hours for the device of a
user): the device can still reach the hosts of the removed group. ADR-0104 removes the group only from the identity
of the caller, not from the firewall. With this idea, the firewall and the identity end together.

## Notes

- The cost: a device that can not reach a server node after a change of its groups loses the overlay until it
  renews. This is a conflict of security and resilience (ADR-0002); the owner decides.
- A certificate that is not in an issue log is not on the blocklist: the rows of ADR-0104 stay necessary.
- The size of the blocklist grows with the group changes in the lifetime of a certificate (a mass change of SCIM).
- The owner decided on 2027-01-01 (question 648) that this is not part of ADR-0104.
