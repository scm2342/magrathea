# IDEA-0043: The firewall mode of a host: Magrathea writes the rules, or the host admin does

- Status: Promoted to plan 54 (draft for release 0.41)
- Date: 2026-12-10
- Related ADRs: ADR-0027 (the gateway: no new connections from the site into the overlay), ADR-0002 (the secure
  default; the admin can select the other option), ADR-0014 (the reported mode is a statement of the device)

## Idea

On a gateway or an exit node (Linux), the keeper writes the nftables table `inet magrathea` (forward, input,
postrouting with NAT, output for the kill switch) and turns on the forwarding of the host. A host with its own
firewall can conflict with it. The admin of the host (root, not the network) selects a mode:

- `managed` (the default, as now): Magrathea writes and keeps its table.
- `external`: Magrathea writes no rules. A command (for example `magrathea gateway rules`) shows the rules that it
  needs, for the ruleset of the host admin. At run time, Magrathea checks that the forwarding works and that its
  protections are there (the block of the site, the input limit, the kill switch), and warns when they are not.

The mode is a flag or a local file that only root can change. The agent reports the mode; the frontends show it
(for example "firewall: external").

In both modes: Magrathea finds a chain of another table on the same hook with the policy `drop` (or a rule that
drops the overlay) and shows it as the probable cause when the exit does not work.

## Reason

nftables runs all base chains of a hook; a drop in one table wins. Thus:

1. A forward chain of the host admin with the policy `drop` stops the exit, and nothing says why.
2. The forwarding (`net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding`) is for all interfaces of the host: with a
   forward policy `accept` of the host admin, the host then also routes between its other interfaces.
3. The protections of Magrathea depend on its own chains; an admin can not put them into a managed ruleset now.

A host admin with a complex firewall (firewalld, a NixOS firewall, Docker) needs control and a clear diagnosis.

## Notes

- ADR-0002: `external` moves the protections to the host admin. The default stays `managed`. The documentation
  must name the rules that are necessary for the security (the block of the site, ADR-0027; the input limit, F27;
  the kill switch) and the run-time check must warn when one is missing.
- Item 2 is also a point for `managed`: the forward chain of Magrathea could drop the forwarding that is not for
  the overlay, but only when the host had the forwarding off before (else it breaks the routing of the host).
  Check this separately; it can be a finding of a security round.
- Other platforms: macOS has no exit node; Windows (plan 52) has its own firewall.
- Related: IDEA-0042 (the reported hash of local files), IDEA-0044 (local hooks).
