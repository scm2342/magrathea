# The edge (the public component)

The edge is the optional public part of the networks of an organization: one small web server, `magrathea edge`. It
serves the discovery document, the landing page of the join links, the HTTPS redirect URI of the IdP and SCIM. With
the method `request`, the discovery also offers [access requests](devices.md#access-requests). Without an edge, the
devices join with a join token or the `MGJ1:` text, and the login at an IdP uses a browser on the device.

The edge keeps no secret of a network and makes no decision. The server nodes publish a signed bundle to it, and they
poll the requests that it holds (a pull relay). The server nodes need only outbound HTTPS to the edge. The edge keeps
no data of a network on disk.
**The edge sees the SCIM token, the SCIM data and the OIDC codes in transit: its operator is a trusted party.**
Refer to [Security](#security).

## Set up the edge

Before you start, you must have a public host name for the edge (for example `join.example.org`), and the role owner
or admin in the network.

1. Install the edge on its host ([The installation](#the-installation)).
2. Write its configuration with the network and its fingerprint ([The configuration](#the-configuration)).
3. Attach the network to the edge: `magrathea admin edge attach https://join.example.org/n/prod`
   ([Attach a network](#attach-a-network)).
4. For a login through the edge, register the redirect URI at the IdP ([OIDC through the edge](#oidc-through-the-edge)).

`magrathea admin edge list` then shows the edge.

## The configuration

A minimal configuration with certificates from Let's Encrypt (`/etc/magrathea/edge.yaml`):

```yaml
tls:
  mode: acme
  acme:
    accept_terms: true                          # necessary: you accept the terms of the CA
    state_dir: /var/lib/magrathea-edge/acme     # necessary: the account key and the certificates (0700)
hosts:
  - name: join.example.org
networks:
  - host: join.example.org
    network: prod          # the name in the paths: /n/prod/…
    fingerprint: 033bc0c0…  # the network fingerprint (magrathea admin node list): the trust anchor of the bundles
    listed: true           # in /.well-known/magrathea of the host (default false: only /n/prod/.well-known/magrathea)
```

```sh
magrathea edge -config /etc/magrathea/edge.yaml
```

SIGHUP reads the configuration again. The edge reads a changed certificate file again at the next connection.

The TLS modes:

- `acme`: the edge gets the certificates of its configured hosts from Let's Encrypt or another ACME CA, with the
  challenges TLS-ALPN-01 (port 443) and HTTP-01 (port 80). The state directory has no data of a network, but it must
  stay after a restart: else the rate limits of the CA stop new certificates. Use `acme` for one instance only.
- `files`: the certificates come from files, for example from certbot or `security.acme` of NixOS.
- `proxy`: the edge speaks HTTP, and a proxy ends TLS. The proxy is a trusted party. It must wait 60 seconds or more
  for an answer (the long poll of the server nodes), and it must route `/.well-known/magrathea`,
  `/.well-known/assetlinks.json`, `/j`, `/n/` and `/edge/v1/`.

### All keys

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

The edge has no path `access`: an access request goes to the API of the server nodes. The path gets HTTP 404.

## The installation

Each installation runs `magrathea edge -config <file>` as the user `magrathea-edge`, with only the capability
`CAP_NET_BIND_SERVICE`. The edge needs no other component of Magrathea on its host.

### NixOS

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
`acme` for the certificate files of `security.acme` (the mode `files`).

### Debian, Ubuntu and Fedora

Install the package `magrathea-edge` from the release. It has no binary and needs the package `magrathea` of the same
version. Give both files, also at an update:

```sh
sudo apt install ./magrathea_<version>_amd64.deb ./magrathea-edge_<version>_all.deb
sudo dnf install ./magrathea-<version>-1.x86_64.rpm ./magrathea-edge-<version>-1.noarch.rpm
sudoedit /etc/magrathea/edge.yaml
sudo systemctl start magrathea-edge
```

- The package enables the unit `magrathea-edge`. The agent of a device stays off until the host joins as a device.
- An update restarts the edge. `apt remove` (`dnf remove`) stops it and keeps the configuration file.
- `apt purge` also deletes `/var/lib/magrathea-edge`, but not while an edge of `magrathea install -edge` uses it.
- `magrathea install -edge` refuses a host with the package.

### Other Linux distributions with systemd

```sh
sudo magrathea install -edge      # the user magrathea-edge and the unit magrathea-edge (enabled)
sudoedit /etc/magrathea/edge.yaml
sudo systemctl start magrathea-edge
sudo systemctl reload magrathea-edge   # after a change of the configuration (SIGHUP)
```

- The unit starts only when `/etc/magrathea/edge.yaml` exists. Its state directory is `/var/lib/magrathea-edge`
  (for `tls.acme.state_dir: /var/lib/magrathea-edge/acme`).
- `sudo magrathea uninstall -edge` removes the unit, and the binary when no device or server node is on the host.
  `-purge` also removes the state directory and the user. The configuration file stays.

### Kubernetes

Use the Helm chart `contrib/helm/magrathea-edge` (in the source and in the release tarballs). The image is on the
GitHub Container Registry: `ghcr.io/scm2342/magrathea-edge:<version>` (the default of the chart; only version tags, no
`latest`).

**The chart pins the image to the digest of the release.** The release has the file
`magrathea-edge-image-<version>.digest`, signed with the release key, so the cluster pulls only the signed image. The
chart refuses to install without `image.digest`. `image.unpinned=true` accepts the image of the tag; then the cluster
trusts the registry, not the release key.

1. Verify the digest file (the key: `release/minisign.pub`):

   ```sh
   minisign -Vm magrathea-edge-image-<version>.digest -p minisign.pub
   ```

2. Install the chart. It runs one replica by default (`replicaCount`), in the mode `proxy` on port 8080, behind your
   Ingress:

   ```sh
   helm install edge contrib/helm/magrathea-edge \
     --set image.digest="$(cat magrathea-edge-image-<version>.digest)" \
     -f values.yaml     # config.hosts, config.networks, config.proxy.trusted, ingress (see values.yaml of the chart)
   ```

The values of the chart:

- Select one: `ingress.enabled`, or `httpRoute.enabled` with `httpRoute.parentRefs`. `httpRoute` makes an
  `HTTPRoute` of the Gateway API that attaches to your Gateway. The chart never owns the Gateway. `httpRoute.timeout`
  has the default 90s, more than the long poll of the server nodes.
- `networkPolicy.enabled` (default on): only ingress to the port of the edge, and no egress (the edge connects to
  nothing). `networkPolicy.ingressFrom` can limit the ingress to the proxy.
- The chart needs only the rights of its namespace: no CRD and no cluster role. The `HTTPRoute` needs the Gateway API
  in the cluster.
- `certManager.issuer` (`certManager.kind`: `ClusterIssuer` or `Issuer`) adds the cert-manager annotation to the
  Ingress; cert-manager then makes the TLS secret of `ingress.tls`. With the Gateway API, TLS is on your Gateway: set
  cert-manager there.

With your own registry: the release also has the image as a tarball, signed with the release key. Or build it from
the source with `nix build .#edge-image`.

```sh
minisign -Vm magrathea-edge-image-<version>.tar.gz -p minisign.pub
docker load < magrathea-edge-image-<version>.tar.gz                  # then push it to your registry
```

Then set `image.repository` (for example `registry.example.org/magrathea-edge`) and `image.digest` to the digest in
your registry, or set `image.unpinned=true`. The digest file has the digest of the image on ghcr.io; a push to another
registry can change it.

## Attach a network

Both sides must agree. The operator of the edge adds the network to its configuration (`networks`, with the
fingerprint). An owner or admin of the network attaches it (high):

```sh
magrathea admin edge attach https://join.example.org/n/prod                       # the web PKI checks the TLS key
magrathea admin edge attach -relay https://10.0.0.5:8443 -spki 5f3a… https://join.example.org/n/prod
magrathea admin edge list
magrathea admin edge detach https://join.example.org/n/prod
```

- The public URL is `https://<host>[<prefix>]/n/<network>`. The relay URL (`-relay`) is `https://<host>[:<port>]` of
  the relay API, for example its separate listener (`relay_listen`) in a private network. Default: the host of the
  public URL.
- `-spki` pins the TLS key of the edge (the SHA-256 of its SubjectPublicKeyInfo in hex). Then the nodes check only the
  pin, not the web PKI. For example: `openssl x509 -in cert.pem -pubkey -noout | openssl pkey -pubin -outform der |
  sha256sum`.
- Each credential node publishes the bundle each minute and polls the requests. The bundle has the manifest chain, a
  descriptor without a token, and the methods: `oidc` with an IdP, `request` when the network accepts access requests.
- A node logs a failed publish and counts it (`magrathea_security_alerts_total{kind="edge_publish"}`).
- When the manifest has the credential nodes, the edge accepts the bundle, the poll and the answer only from a
  credential node. With an older manifest, it accepts each server node.
- The web GUI: **Advanced**, **The edge**.

## OIDC through the edge

A login or an enrollment with the flow `web` goes through the edge: the browser can be on any device. The edge only
holds the redirect until a credential node takes it. The diagram shows the steps and where each check is:

```mermaid
sequenceDiagram
    participant D as Device (magrathea login -web)
    participant N as Credential node
    participant B as Browser
    participant I as IdP
    participant E as Edge
    D->>N: Begin the login
    Note over N: Record the hash of the state
    N-->>D: Link to the IdP, signed challenge
    D->>B: The user opens the link
    B->>I: Log in
    I-->>B: Redirect to the edge: code and state
    B->>E: Callback (the edge holds it)
    N->>E: Poll (signed with the node key)
    E-->>N: The callback
    Note over N: Check: a begun login has this state<br/>Seal the code to the credential key
    N-->>B: Page "the login continues on your device" (through the edge)
    D->>N: Complete the login with the challenge (each 2 seconds)
    Note over N: Check: the state is used only one time
    N->>I: Exchange the code (PKCE)
    Note over N: Check the ID token: signature, nonce, audience, key claim
    N-->>D: Session or certificate
```

**The flow `web`**: a login or an enrollment with a link for a browser on any device (`magrathea login -idp corp
-web`, `magrathea join -web`).

- It needs the client `web` of the IdP (`magrathea admin idp put … -web-client <ID>`), with the redirect URI
  `https://<host>[<prefix>]/n/<network>/oidc/callback` (the first attachment of the network). Keep
  `paths.oidc_callback` at its default.
- The edge holds a callback for at most 30 seconds by default (`limits.answer_wait`).
- A callback without a begun login writes nothing (HTTP 400). At most 1000 web logins are open at one time. A begun
  login and its sealed code stay 10 minutes in the state.

**Back-channel logout**: register `https://<host>[<prefix>]/n/<network>/oidc/backchannel-logout` at the IdP.

- The node checks the logout token: the signature of the IdP of its issuer, the audience, the event, the time, and
  the `jti` (one time only).
- The sessions of the user (the admin functions, MCP) end. With the logout effect `devices` (the coupling `session`),
  the user lapses (`logout`) until a login. A token with only `sid` does nothing.
- The node finds the user by the claim `sub` of the logout token: by the key claim when the key claim is `sub`, else
  by the `sub` that the node records at each login.
- A token that names no user gives the audit event `logout.unmatched` and a warning in the log.
- The state machine also refuses a session from before the logout (for example in an approval or a debug query).

## More replicas

The replicas of the edge share the waiting requests and the bundles through each other (the peers), without an
external queue. A bundle that a node publishes to one replica goes to all replicas, and each replica checks its
signature and its manifest chain. In Kubernetes:

```sh
helm upgrade edge contrib/helm/magrathea-edge --reuse-values --set replicaCount=2
```

With `replicaCount` 2 or more, the chart adds a headless Service of the peers (`<release>-peers`), a Secret with the
shared peer key (made one time, kept at an upgrade), a PodDisruptionBudget (`minAvailable: 1`), a preferred
anti-affinity across the nodes, and the peer rules of the NetworkPolicy:

- Ingress and egress on the peer port only between the replicas of the release.
- Egress to the DNS (port 53) of the cluster for the headless Service: `peers.dnsTo`, default the pods
  `k8s-app: kube-dns` in `kube-system`. Change it for another DNS of the cluster.

**With `helm template` or Argo CD, make the peer key yourself.** The chart keeps the key with `lookup`, which finds
nothing with these tools: each render then makes a new key, and the replicas stop sharing requests until all of them
restarted. Make a Secret with 32 or more random bytes in `key`, and set `peers.existingSecret` to its name.

- **The rate limits and the quotas (`limits`) apply in each replica:** with N replicas, a client gets N times the
  limit. The limits of the server nodes and the mass brake of SCIM do not change.
- The peer requests that a replica holds have their own limit of the size of `limits.waiting`. Thus the places for
  SCIM stay free when the other replicas get many requests without authentication.
- The peers use TLS with a key that all replicas derive from the shared key, and each call has a value from the shared
  key. A replica with another key gets nothing. A peer is not more trusted than its replica: the cluster checks each
  request and each answer.
- The loss of a replica loses only the requests that wait in it. The clients try again (a login again; the IdP sends
  SCIM again).
- `GET /readyz` (on the public listener, for any host name) answers 200 when the replica has a bundle of each attached
  network, else 503. A new replica gets the bundles from its peers in some seconds. With peers, a replica is also
  ready after 20 seconds (the first replica, or a network that no node publishes); without peers, at once. The
  readiness probe of the chart uses `/readyz`.

Outside Kubernetes:

- Use the section `peers` of the configuration, with a list of the other replicas and a key file (mode 0600) on each
  host.
- The peer port (default 8444) listens on all addresses of the host. Only the replicas need it: set `peers.listen` to
  the address of the internal network, or close the port for all other hosts with a firewall.
- Use `/readyz` as the health check of a load balancer.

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
| `/readyz` | 200 when the replica has a bundle of each attached network, else 503 ([More replicas](#more-replicas)) |

## Security

- **TLS ends at the edge** (or at the proxy in the mode `proxy`), so the edge sees in transit what the clients and the
  IdP send to these paths. Its operator is a trusted party for them. This includes the SCIM requests (the users, their
  e-mail addresses, the groups) and the codes of the OIDC redirect. The SCIM token itself does not go to the nodes,
  but the edge and the TLS terminator see it.
- The edge keeps the bundle of a network only when its manifest chain starts at the configured fingerprint and a
  node of its current manifest signed it. It keeps the newest one. A node that is not in the current manifest gets
  HTTP 403 at the relay API.
- A poll gives a waiting request to one node for 10 s (the lease). Only that node can answer it; the answer of another
  node gets HTTP 403. After the lease, the next poll can give the request to another node.
- An unknown host or network gives HTTP 404. With TLS, the server name of the connection must be the host of the
  request.
- With TLS at the edge (the modes `files` and `acme`), each answer has `Strict-Transport-Security: max-age=31536000`.
  In the mode `proxy`, set it at the proxy.
- The pages have a strict Content-Security-Policy. The answers of a node are text, HTML without scripts, or JSON, and
  a redirect goes only to HTTPS.
- **Protect `tls.acme.state_dir` of the mode `acme`:** it has the ACME account key and the certificates. The unit
  gives it only to the user `magrathea-edge`.
- The waiting requests are only in memory: a restart of the edge loses them (the IdP and the browser try again).
- Put `relay_listen` on an address that only the server nodes reach (for example a private network or a firewall
  rule). On the public listener, the relay API counts only the calls that fail the check of the signature against
  the rate limit of the client address (`limits.rate`), not the signed calls of the nodes. Each relay request needs
  the signature of a node of the manifest.
- A node tries a refused answer two more times, and logs a lost answer ("edge: the answer is lost").

## Tests

- The VM test `edge` tests the NixOS module, the TLS mode `acme`, the discovery by domain and an access request. The
  OIDC redirect through the edge has only unit tests.
- The VM test `pkg-edge` tests the package on Fedora 43 (SELinux enforcing). The VM test `plain-systemd` tests
  `install -edge` and `uninstall -edge -purge`.
- `helm lint` and `helm template` check the chart (the check `helm-lint`). The VM test `edge-k3s` tests it in a k3s
  cluster with two replicas behind the Traefik Ingress. Other Ingress controllers and the Gateway API are not tested
  in a cluster.
- The VM tests do not use the registry; the check `release-tool-rules` tests the digest of the image and its copy
  without the network.

## Networks with older server nodes

- **The update from release 0.23.0 or older:** update the edge first, then the server nodes. The edge sends only the
  SHA-256 of a SCIM bearer token to the nodes. A node of release 0.23.1 or later refuses a SCIM request with the token
  itself (HTTP 502 to the IdP). A newer edge sends no token to a node of 0.23.0 or older (HTTP 401 to the IdP). Between
  the two steps, SCIM requests fail, and the IdP sends them again later. The OIDC redirect and back-channel logout work
  in each order.
- A user who did not log in after an update from release 0.23.0 or older has no recorded `sub` yet (refer to
  back-channel logout in [OIDC through the edge](#oidc-through-the-edge)).
- After an update from a release before 0.26, run `magrathea admin node credential-roles` (refer to
  [Server nodes](server-nodes.md#credential-nodes)).
