# IDEA-0052: The agent installs a root certificate of the network

- Status: Parked
- Date: 2026-12-18
- Related ADRs: ADR-0092 (makes it impossible without a new decision: the agent does not change a trust store;
  easier in the technique: a checked certificate with limits is in the state), ADR-0014 (no change: the limits of
  the certificate are checked on the server nodes), ADR-0091 (no change)

## Idea

The agent puts the root certificate of a document (plan 60) into the trust store of the device, after the user
accepted a grant document. The agent removes it when the device leaves the network or the document is retired.

## Reason

With plan 60, each user saves the file and installs it by hand, differently on each platform. Many users will not do
it, and they will then see a warning of the browser.

## Notes

- The owner is sceptical (2026-12-18, question 503): the trust store of a device is not a part of a virtual
  network. Thus the status is Parked.
- Each platform has another store, and some programs have their own (Firefox on some platforms, Java, the apps of
  Android from version 7). On Android, an app can not install a CA certificate without the user.
- The agent needs new rights (root on Linux, the system keychain on macOS, the machine store on Windows).
- It must be a grant of the user (plan 47 §6), not a setting that the admin forces.
- The device management of an organization (MDM) does this today, and it is the better place for it.
