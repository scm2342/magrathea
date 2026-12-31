# Services of your device

A service makes a TCP port of your Linux device reachable in the network, for a limited time and for a limited
audience: for example a development server on port 3000 for your other devices, or for your team. The service gets
its own name and its own address. A person who reaches the service does not reach your device itself or its other
ports.

You can publish a service only when your admin gives you an **offer**: the groups of the audience that you can
select, the audience `own` (your other devices), the most services of one device, and the longest time. When
`services publish` refuses the service, the message gives the limit; ask your admin for an offer.

## Publish a service

```sh
magrathea services publish -name preview -port 3000 -to own -for 8h
magrathea services publish -name preview -port 3000=127.0.0.1:5173 -to own,team -for 2h   # another local backend
magrathea services list
```

- `-name` is a DNS label. The name of the service in the network is `<service>.<device>.<login>.<zone>`, for example
  `preview.laptop.alice.home.internal`.
- `-port` is a list of TCP ports. `<port>=<backend>` sends the port to another local address: `127.0.0.0/8` or
  `::1` with a port. Without it, the port goes to the same port on `127.0.0.1`. A backend that needs to know the
  caller has another form (refer to [The local backends](../admin/services.md#the-local-backends)).
- `-to` is the audience: `own` (your other devices) and the groups of the offer.
- `-for` is the time until the end (`30m`, `8h`, `7d`), at most the time of the offer. Without `-for`, the service
  gets the time of the offer.
- When the offer requires an approver, the service waits until an admin approves it. Its name and its address are
  reserved.
- `magrathea status`, the web GUI and the tray show `this device offers N services in the network` while a service of
  the device is in the network.

**Your program sees each connection from a loopback address.** A program that trusts local connections (a database
that trusts `127.0.0.1`, an admin page for the local host) then trusts each person who reaches the service. Publish
only a program that requires its own login, or that shows only what the audience can see.

## Stop, start and remove

```sh
magrathea services stop preview
magrathea services start preview            # the same ports and audience, with a new end
magrathea services start -for 1h preview
magrathea services remove preview
```

- A stopped service is not in the network. Its name and its address stay reserved for 30 days; then the network
  removes it.
- At its end, the service stops. `services start` starts it again with a new end.
- A disconnect of the device (`magrathea disconnect`, the tray) and **Forget network** stop all services of the
  device. The tray item **Stop all services** stops them too.
- The page **This device**, **Services** of the web GUI has the same functions.

## Your consent

- `services publish`, `services start` and `services remove` ask for your password (polkit), on the device that you
  joined. Another user of the computer needs the password of an admin of the computer. `services stop` asks for no
  password. Root and the members of the group of the agent socket get no question.
- **The consent protects you against the programs of your device**: other programs can not publish a port without
  your password. The exceptions: a pre-approval that you set ([The pre-approval](#the-pre-approval)), and the
  programs of root or of a member of `magrathea-users`.
- **The consent does not protect you against root on the device.**

## The pre-approval

A tool that starts a development server can publish it without your password, inside limits that you set:

```sh
magrathea services allow -ports 3000-3999 -to own -until 7d
magrathea services allow -clear
```

- Inside the pre-approval, `services publish` and `services start` need no password: each port in a range, each
  member of the audience in the pre-approval, and an end before the end of the pre-approval. Without `-for`, the
  service ends with the pre-approval.
- The ranges are also the local ports: the backend of each port (`<port>=<backend>`) must have a port in a range.
  A change of the backend of a port that already has one asks for your password.
- The pre-approval has at most 16 port ranges, never all ports, and ends at most 30 days from now.
- `services allow` asks for your password. `services list` shows the pre-approval.

For the admins: refer to [Services of a device](../admin/services.md).
