# IDEA-0027: The renewal of the certificates on Android while the VPN is off

- Status: Rejected (the owner, 2026-12-01: the app renews when the user connects, as Linux when the agent runs;
  no renewal in the background. The idle limit of release 0.28 asks the owner again after a long idle time.)
- Date: 2026-12-01
- Related ADRs: ADR-0059 (a renewal in the background must not count for the idle time)

## Idea

The Android app renews the certificates in the background while the VPN is off (WorkManager, for example once a
day when the phone has a network). A device that was offline for longer than its bootstrap certificate is valid
renews with the device signing key only (the server does not check the certificate for a signed request), so that
it does not need a new join.

## Reason

On Android, the control loop of the agent runs only while the VPN is on. From release 0.26.1, Connect renews an
expired operational certificate before Nebula starts (bug report of 2026-12-01), or installs the bootstrap
certificate (90 days). A renewal in the background makes each start fast, and the bootstrap certificate is then only
a fallback.

## Notes

- A renewal in the background needs the network of the phone and the battery rules of Android (Doze).
- A renewal with only the device signing key after a long time: the server must still know the device (not
  revoked); the risk of a stolen phone is the same as with a valid bootstrap certificate.
- An emulator test with the VPN off for longer than the operational lifetime.
