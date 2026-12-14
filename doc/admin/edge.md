# The edge (the public component)

> This page has the edge process, its configuration, the installation, its public pages, the attachment of a
> network, the OIDC redirect through the edge, back-channel logout, and the discovery by domain (with the method
> `request` when the network accepts [access requests](devices.md#access-requests)). The VM test `edge` tests the
> NixOS module, the TLS mode `acme`, the discovery and an access request; the OIDC redirect through the edge has only
> unit tests.

The edge is the optional public part of the networks of an organization: one small web server, `magrathea edge`. It
serves the discovery document, the landing page of the join links, the HTTPS redirect URI of the IdP and SCIM. It keeps
no secret of a network and makes no decision: the server nodes publish a signed bundle to it, and they poll the requests
that it holds (a pull relay). The server nodes need only outbound HTTPS to the edge; the edge has no data on disk.

```sh
magrathea edge -config /etc/magrathea/edge.yaml
```

## The configuration

```yaml
tls:
  mode: files            # files (the certificate and the key from files), acme or proxy (HTTP behind a proxy that ends TLS)
  acme:                  # only the mode acme
    directory: https://acme-v02.api.letsencrypt.org/directory   # the default
    accept_terms: true   # necessary: you accept the terms of the CA
    email: admin@example.org             # optional: the contact of the ACME account
    state_dir: /var/lib/magrathea-edge/acme   # necessary: the account key and the certificates (0700)
    http_listen: ":80"   # HTTP-01 and the redirect to HTTPS; "off": none (then only TLS-ALPN-01 on :443)
listen: ":443"           # default :443 (files, acme), :80 (proxy)
relay_listen: ""         # optional: a separate listener of the relay API /edge/v1/… (recommended: only the nodes reach it)
hosts:
  - name: join.example.org
    cert_file: /var/lib/acme/join.example.org/fullchain.pem
    key_file: /var/lib/acme/join.example.org/key.pem
    prefix: ""           # optional: a path prefix of all endpoints except /.well-known/…
networks:
  - host: join.example.org
    network: prod        # the name in the paths: /n/prod/…
    fingerprint: 033bc0c0…   # the network fingerprint (magrathea admin node list): the trust anchor of the bundles
    listed: true         # in /.well-known/magrathea of the host (default false: only /n/prod/.well-known/magrathea)
proxy:
  trusted: [10.0.0.0/8]  # the forwarded header only from these addresses (the rate limits use the client address)
paths:                   # optional, with {network}
  oidc_callback: /n/{network}/oidc/callback
  backchannel_logout: /n/{network}/oidc/backchannel-logout
  scim: /n/{network}/scim/v2   # the base: the edge relays all paths below it
limits:                  # for each network
  waiting: 100           # waiting requests; the OIDC callbacks and the back-channel logouts together get at
                         # most 3/4 of them, the rest is for SCIM
  body: 65536            # bytes, at most 1048576; the path and the query of a request: at most 8 KiB (else HTTP 414)
  rate: 20               # requests each second for each client address (burst 40); also before the relay API
                         # when relay_listen is empty: there only the calls without a valid signature
  answer_wait: 30s       # the longest wait for a server node
peers:                   # more replicas; empty addresses: one replica (the default)
  addresses: edge-peers.edge.svc.cluster.local   # a DNS name with the addresses of all replicas, or host:port,host:port
  port: 8444             # the peer port (default 8444); listen: the peer listener (default :<port>)
  key_file: /etc/magrathea-peer/key   # the shared key of the replicas (32 bytes or more; the same on all)
```

The edge has no path `access` (an access request goes to the API of the server nodes): it ignores the key
`paths.access` of an older configuration, and the path gets HTTP 404.

SIGHUP reads the configuration again. A changed certificate file is read again at the next connection.

The TLS modes:

- `files`: the certificates come from files, for example from certbot or `security.acme` of NixOS.
- `acme`: the edge gets the certificates of its hosts itself, from Let's Encrypt or another ACME CA, with the
  challenges TLS-ALPN-01 (port 443) and HTTP-01 (port 80). It asks only for the configured hosts. The state directory
  must stay after a restart (else the rate limits of the CA stop new certificates); it has no data of a network. Use
  `acme` for one instance only.
- `proxy`: the edge speaks HTTP; a proxy ends TLS and is a trusted party. The proxy must wait 60 seconds or more for an
  answer (the long poll of the server nodes) and must route `/.well-known/magrathea`,
  `/.well-known/assetlinks.json`, `/j`, `/n/` and `/edge/v1/`.

## The installation

Each installation runs `magrathea edge -config <file>` as the user `magrathea-edge`, with only the capability
`CAP_NET_BIND_SERVICE`. The edge needs no other component of Magrathea on its host.

NixOS (the module of the flake):

```nix
services.magrathea.edge = {
  enable = true;
  openFirewall = true;          # the TCP ports 443 and 80
  settings = {
    tls.mode = "acme";
    tls.acme = { accept_terms = true; email = "admin@example.org"; state_dir = "/var/lib/magrathea-edge/acme"; };
    hosts = [ { name = "join.example.org"; } ];
    networks = [ { host = "join.example.org"; network = "prod"; fingerprint = "033bc0c0…"; listed = true; } ];
  };
};
```

`configFile` replaces `settings` with a file outside the store. `extraGroups` gives the user more groups, for example
`acme` for the certificate files of `security.acme` (the mode `files`). Tested in the VM test `edge`.

Debian, Ubuntu and Fedora: the package `magrathea-edge` from the release (it has no binary: it needs the package
`magrathea` of the same version). Give both files, also at an update:

```sh
sudo apt install ./magrathea_<version>_amd64.deb ./magrathea-edge_<version>_all.deb
sudo dnf install ./magrathea-<version>-1.x86_64.rpm ./magrathea-edge-<version>-1.noarch.rpm
sudoedit /etc/magrathea/edge.yaml
sudo systemctl start magrathea-edge
```

The package enables the unit `magrathea-edge`; the agent of a device stays off on the host until the host joins as a
device. An update restarts the edge. `apt remove` (`dnf remove`) stops it; the configuration file stays. `apt purge`
also deletes `/var/lib/magrathea-edge` (not while an edge of `magrathea install -edge` uses it). `magrathea install
-edge` refuses a host with the package. The VM test `pkg-edge` tests the package on Fedora 43 (SELinux enforcing).

Other Linux distributions with systemd:

```sh
sudo magrathea install -edge      # the user magrathea-edge and the unit magrathea-edge (enabled)
sudoedit /etc/magrathea/edge.yaml
sudo systemctl start magrathea-edge
sudo systemctl reload magrathea-edge   # after a change of the configuration (SIGHUP)
```

The unit starts only when `/etc/magrathea/edge.yaml` exists. Its state directory is `/var/lib/magrathea-edge` (for
`tls.acme.state_dir: /var/lib/magrathea-edge/acme`). `sudo magrathea uninstall -edge` removes the unit (and the
binary when no device or server node is on the host); `-purge` also removes the state directory and the user. The
configuration file stays. The VM test `plain-systemd` tests `install -edge` and `uninstall -edge -purge`.

Kubernetes: the Helm chart `contrib/helm/magrathea-edge` (in the source and in the release tarballs). The image is
on the GitHub Container Registry: `ghcr.io/scm2342/magrathea-edge:<version>` (the default of the chart; only version
tags, no `latest`). The chart pins it to the digest of the release: the release has the file
`magrathea-edge-image-<version>.digest`, signed with the release key. Then the cluster pulls only the signed image.
The chart refuses to install without `image.digest`; `image.unpinned=true` accepts the image of the tag (then the
cluster trusts the registry, not the release key):

```sh
minisign -Vm magrathea-edge-image-<version>.digest -p minisign.pub   # the key: release/minisign.pub
```

The chart runs one replica by default (`replicaCount`; more replicas: see below), in the mode `proxy` on port 8080,
behind your Ingress:

```sh
helm install edge contrib/helm/magrathea-edge \
  --set image.digest="$(cat magrathea-edge-image-<version>.digest)" \
  -f values.yaml     # config.hosts, config.networks, config.proxy.trusted, ingress (see values.yaml of the chart)
```

With your own registry: the release also has the image as a tarball, signed with the release key. Or build it from
the source with `nix build .#edge-image`.

```sh
minisign -Vm magrathea-edge-image-<version>.tar.gz -p minisign.pub
docker load < magrathea-edge-image-<version>.tar.gz                  # then push it to your registry
```

Then set `image.repository` (for example `registry.example.org/magrathea-edge`) and `image.digest` to the digest in
your registry, or `image.unpinned=true`. The digest file is the digest of the image on ghcr.io; a push to another
registry can change it. The VM tests do not use the registry (the check
`release-tool-rules` tests the digest of the image and its copy without the network).

- `ingress.enabled` or `httpRoute.enabled` with `httpRoute.parentRefs`: an `HTTPRoute` of the
  Gateway API that attaches to your Gateway (the chart never owns the Gateway; `httpRoute.timeout` default 90s, more
  than the long poll of the server nodes). Select one.
- `networkPolicy.enabled` (default on): only ingress to the port of the edge
  (`networkPolicy.ingressFrom` can limit it to the proxy), and no egress: the edge connects to nothing.
- The chart needs only the rights of its namespace: no CRD (the `HTTPRoute` needs the Gateway API in the cluster), no
  cluster role.
- `certManager.issuer` (`certManager.kind`: `ClusterIssuer` or `Issuer`): the annotation of
  cert-manager on the Ingress; cert-manager then makes the TLS secret of `ingress.tls`. With the Gateway API, TLS is on
  your Gateway: set cert-manager there.

### More replicas

The edge keeps the waiting requests in memory, in the replica where the client waits, and a server node polls one
replica through the Ingress. More replicas share the requests between them, without an
external queue: a replica with a waiting request and no poll of a node tells the other replicas (its peers); a
replica with a waiting poll takes a lease of the request from it and gives it to its node; the answer goes back the
same way. A bundle that a node publishes to one replica goes to all replicas (at once, and each 10 seconds again for
a replica that started later; each replica checks the signature of the bundle and its manifest chain).

```sh
helm upgrade edge contrib/helm/magrathea-edge --reuse-values --set replicaCount=2
```

With `replicaCount` 2 or more, the chart adds a headless Service of the peers (`<release>-peers`), a Secret with the
shared peer key (made one time and kept at an upgrade), a PodDisruptionBudget (`minAvailable: 1`), a preferred
anti-affinity across the nodes, and the peer rules of the NetworkPolicy: ingress and egress on the peer port only
between the replicas of the release, and egress to DNS (port 53) of the cluster for the headless Service
(`peers.dnsTo`, default: the pods `k8s-app: kube-dns` in `kube-system`; change it for another DNS of the cluster).
The chart keeps the key with `lookup`, which finds nothing with `helm template` or Argo CD: there, each render makes a
new key, and the replicas stop sharing requests until all of them restarted. With these tools, make a Secret with the
key in `key` (32 or more random bytes) and set `peers.existingSecret` to its name. With one replica, the chart
has none of them, and the NetworkPolicy has no egress.

- The peers use TLS with a key that all replicas derive from the shared key (each replica pins it), and each call has
  a value from the shared key. A replica of another key gets nothing. A peer is not more trusted than its replica: the
  cluster checks each request and each answer as before.
- The rate limits and the quotas (`limits`) apply in each replica: with N replicas, a client gets N times the limit.
  The limits of the server nodes and the mass brake of SCIM do not change. The requests of peers that a replica holds
  do not use its places (`limits.waiting`): they have their own limit of the same size, so that the places for SCIM
  stay free when the other replicas get many requests without authentication.
- The loss of a replica loses only the requests that wait in it; the clients try again (a login again; the IdP sends
  SCIM again).
- Outside Kubernetes: the section `peers` of the configuration, with a list of the other replicas and a key file
  (mode 0600) on each host.
- The edge answers `GET /readyz` (on the public listener, for any host name): 200 when the replica
  has a bundle of each attached network, else 503. A new replica gets them from its peers in some seconds; the
  readiness probe of the chart uses `/readyz`, so that the Ingress sends no request to a replica that can only refuse
  it. With peers, a replica is also ready after 20 seconds (the first replica, or a network that no node publishes);
  without peers at once. Use it as the health
  check of a load balancer outside Kubernetes too.

The chart is checked with `helm lint` and `helm template` (the check `helm-lint`), and in a k3s cluster with two
replicas behind the Traefik Ingress (the VM test `edge-k3s`). Other Ingress controllers and the Gateway API are not
tested in a cluster.

### The update from release 0.23.0 or older

The edge sends only the SHA-256 of a SCIM bearer token to the nodes, not the token. A node of release 0.23.1 or later
refuses a SCIM request with the token itself (HTTP 502 to the IdP), and a newer edge sends no token to a node of 0.23.0
or older (HTTP 401 to the IdP). There is no compatibility between the two. Update in this order: first the edge, then
the server nodes. Between the two steps, SCIM requests fail; the IdP sends them again later. The OIDC redirect and
back-channel logout work in each order.

## Attach a network

Both sides must agree: the operator of the edge adds the network to its configuration (`networks`, with the
fingerprint), and an owner or admin of the network attaches it (high):

```sh
magrathea admin edge attach https://join.example.org/n/prod                       # the web PKI checks the TLS key
magrathea admin edge attach -relay https://10.0.0.5:8443 -spki 5f3a… https://join.example.org/n/prod
magrathea admin edge list
magrathea admin edge detach https://join.example.org/n/prod
```

- The public URL is `https://<host>[<prefix>]/n/<network>`; the relay URL (`-relay`) is `https://<host>[:<port>]`
  of the relay API, for example its separate listener (`relay_listen`) in a private network; default: the host of
  the public URL.
- `-spki`: a pin of the TLS key of the edge (the SHA-256 of its SubjectPublicKeyInfo in hex); then the nodes check
  only the pin, not the web PKI. For example: `openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin
  -outform der | sha256sum`.
- Each credential node publishes the bundle (the manifest chain, a descriptor without a token, the methods: `oidc`
  with an IdP, `request` when the network accepts access requests) each minute, and polls the requests. A node logs
  a failed publish and counts it (`magrathea_security_alerts_total{kind="edge_publish"}`).
- The edge accepts the bundle, the poll and the answer only of a credential node, when the manifest has the
  credential nodes (after an update from a release before 0.26: `magrathea admin node credential-roles`, refer to
  [Server nodes](server-nodes.md#credential-nodes)). With an older manifest, it accepts each server node.
- The web GUI: Advanced, "The edge".

## OIDC through the edge

- **The flow `web`**: a login or an enrollment with a link for a browser on any device (`magrathea login -idp corp
  -web`, `magrathea join -web`). It needs the client `web` of the IdP (`magrathea admin idp put … -web-client <ID>`)
  with the redirect URI `https://<host>[<prefix>]/n/<network>/oidc/callback` (the first attachment of the network; keep
  `paths.oidc_callback` at its default). The edge relays the redirect to a credential node, the node keeps the code
  (sealed, 10 minutes) in the state, and the command on the device completes the login. The node that begins a web login
  records the hash of its state first, and a callback without a begun login writes nothing (HTTP 400); at most 1000 web
  logins are open at one time.
- **Back-channel logout**: register `https://<host>[<prefix>]/n/<network>/oidc/backchannel-logout` at the IdP. The node
  checks the logout token (the signature of the IdP of its issuer, the audience, the event, the time, the `jti` one
  time only). The sessions of the user (the admin functions, MCP) end; with the logout effect `devices` (the coupling
  `session`), the user lapses (`logout`) until a login. A token with only `sid` does nothing.
  The node finds the user by the claim `sub` of the logout token: by the key claim when the key claim is `sub`, else
  by the `sub` that the node records at each login. A user who did not log in after an update from release 0.23.0 or
  older has no recorded `sub` yet. A token that names no user is
  the audit event `logout.unmatched` (with a warning in the log). The state machine also refuses a session from
  before the logout (for example in an approval or a debug query).

## The endpoints

| Path | Content |
|------|---------|
| `/.well-known/magrathea` | the discovery document of the host: the listed networks, each with its descriptor without a token and its manifest chain (signed by the network) |
| `/n/<network>/.well-known/magrathea` | the entry of one network (also a network that is not listed) |
| `/j`, `/n/<network>/j` | the static landing page of a join link (no script; the token stays in the fragment); `/n/<network>/j` also shows the QR code of its own address (the invitation without a token, an inline SVG) |
| `/.well-known/assetlinks.json` | Digital Asset Links of the Android app |
| `/n/<network>/oidc/callback`, `…/oidc/backchannel-logout` | held until a server node of the network answers (the relay); HTTP 503 without an answer in 30 s |
| `/n/<network>/scim/v2/…` | SCIM 2.0: relayed only with a bearer token whose SHA-256 is in the bundle; else HTTP 401 at the edge ([SCIM](users.md#scim)). The relay request has only the SHA-256 of the token |
| `/edge/v1/<host>/<network>/bundle`, `…/poll`, `…/answer/<id>` | the relay API for the server nodes: each request signed with a node key |

- The edge keeps the bundle of a network only when its manifest chain starts at the configured fingerprint and a
  node of its current manifest signed it; it keeps the newest one. A node that is not in the current manifest gets
  HTTP 403 at the relay API.
- A poll gives a waiting request to one node for 10 s (the lease). Only that node can answer it; the answer of another
  node gets HTTP 403. After the lease, the next poll can give the request to another node.
- An unknown host or network gives HTTP 404. With TLS, the server name of the connection must be the host of the
  request. With TLS at the edge (the modes `files` and `acme`), each answer has `Strict-Transport-Security:
  max-age=31536000` (in the mode `proxy`, set it at the proxy). The pages have a strict
  Content-Security-Policy; the answers of a node are text, HTML without scripts or
  JSON, and a redirect only to HTTPS.
- The edge sees in transit what the clients and the IdP send to these paths (TLS ends at the edge, or at the proxy in
  the mode `proxy`): its operator is a trusted party for them. This includes the SCIM requests (the
  users, their e-mail addresses, the groups) and the codes of the OIDC redirect; the SCIM token itself does not
  go to the nodes, but the edge and the TLS terminator see it.
- The mode `acme` keeps the ACME account key and the certificates on disk in `tls.acme.state_dir`: protect the
  directory (the unit gives it only to the user `magrathea-edge`).
- The waiting requests are only in memory: a restart of the edge loses them (the IdP and the browser try again).
- Put `relay_listen` on an address that only the server nodes reach (for example a private network or a
  firewall rule). On the public listener, the relay API has the rate limit of each client address for the calls
  that fail the check of the signature (not for the signed calls of the nodes), and
  each request needs the signature of a node of the manifest. A node tries a refused answer two more times, and
  logs a lost answer ("edge: the answer is lost").
