# Privacy

This page tells you which data Magrathea sends, and to whom. It is the privacy statement of the project and of the
Android app.

## The project gets no data

- Magrathea has no telemetry, no analytics, no crash reports and no update check. No part of Magrathea (the
  binary, the packages, the Android app, the tray) connects to a service of the project or of its maintainer.
- The project does not operate a network, a server or an account for you. Thus it can not see your devices, your
  users or your traffic.

## The network gets the data that it needs

Magrathea is self-hosted: the server nodes of a network belong to the organization (or the person) that operates
the network. A device sends data only to its network:

- to the server nodes and the edge of the network (when the network has an edge): the join, the certificates, the
  reports of the device, the logins;
- to the lighthouses and the other hosts of the network through Nebula: the tunnels and the traffic that the policy
  permits;
- to the DNS servers of the network (`dns.servers`) and to an exit node, when the admins set them and you use them.

What the admins of a network can see, and what they can not see: refer to
[Security and privacy for users](user/security.md).

## Other services, only when an admin sets them

The admins of a network can connect it to other services. These services then get the data of their function:

- an identity provider (OIDC, SCIM): the logins and the accounts of the users;
- a certificate authority (ACME, for example Let's Encrypt, in the TLS mode `acme` of the edge): the names of the
  edge;
- the targets of the automatic backups, webhooks, a log or metrics collector (OpenTelemetry, syslog).

## The Android app

- The app uses `VpnService` of Android only for the tunnels of your network. It does not use the services of Google
  Play.
- The camera is only for the QR code of an invitation; the app reads the code on the phone and does not keep the
  pictures.
- The login with an identity provider opens your browser (a Custom Tab); the browser and the identity provider then
  get the data of the login.

## Contact

Questions about privacy go to the address in [`SECURITY.md`](../SECURITY.md).
