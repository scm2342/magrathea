# IDEA-0030: A graphical first start that installs the service

- Status: New
- Date: 2026-12-02
- Related ADRs: ADR-0065 (the agent in the mode "not joined" after the installation: this idea makes the
  installation itself graphical), ADR-0069 (polkit for the agent socket: after the installation, no further root step)

## Idea

When the tray, the web GUI or `magrathea join` starts on a Linux host without the units of Magrathea (a tarball or a
plain binary), it offers "Install the service". It runs `pkexec magrathea install`: the desktop shows its normal
password dialog of an admin one time. Then the agent runs in the mode "not joined", and the user joins without root.

## Reason

`sudo magrathea up` and `sudo magrathea install` need a terminal. A user of a desktop knows the password dialog of
the system better than a terminal, and needs it one time only.

## Notes

- The same code as `magrathea install`; only the start is different.
- pkexec needs a polkit agent of the desktop; without one (a server, ssh), the frontend shows the command instead.
- Distribution packages (Phase 8) make this unnecessary on the distributions that have them.
