# Guide for users

This guide is for the people who use a device in a Magrathea network. You need no role for it. Your admin gives you
an invitation (a join file, `MGJ1:` text or a QR code) and tells you the network fingerprint.

- [Join a device](join.md): put a Linux device into the network.
- [Your account](account.md): the password, the TOTP code, recovery codes, passkeys, the login.
- [Daily use](daily-use.md): the status of your device, names, the exit node, your settings, a new device.
- [Android](android.md): the Android app.
- [Documents](documents.md): the terms of use and the announcements of your network (release 0.35).
- [Security and privacy](security.md): what the join protects, what the admins can see and what they can not see.

What you can do depends on the admin: the policy decides which hosts your devices reach, and the admin can lock
settings. What the admin can see: your devices, their state, their settings (the posture report), which of them
are connected (release 0.19), when the admins turn the reports on, the paths of their tunnels (release 0.25), and
the audit log of your logins and changes (refer to [Security and privacy](security.md)). Only when you turn on the
debug mode, a debugger reads the state and the logs of that device, until the end that you select
([Daily use](daily-use.md#debug-mode)). Magrathea does not record your traffic; when you use an exit node, that
host carries your internet traffic.
