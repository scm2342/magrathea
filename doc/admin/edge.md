# The edge (the public component)

> Release 0.22, in development. This page describes the parts that exist now (steps a to d of plan 32 §12): the
> edge process, its configuration, its public pages, the attachment of a network, the OIDC redirect through the
> edge, back-channel logout, and the discovery by domain (with the method `request` when the network accepts
> [access requests](devices.md#access-requests)). The installation (step e) follows. Not tested outside the unit
> tests yet.

The edge is the optional public part of the networks of an organization (plan 32 §4, ADR-0054): one small web server,
`magrathea edge`. It serves the discovery document, the landing page of the join links, and later the HTTPS redirect
URI of the IdP and SCIM. It keeps no secret of a network and makes no decision: the server nodes publish a signed
bundle to it, and they poll the requests that it holds (a pull relay). The server nodes need only outbound HTTPS to
the edge; the edge has no data on disk.

```sh
magrathea edge -config /etc/magrathea/edge.yaml
```

## The configuration

```yaml
tls:
  mode: files            # files (the certificate and the key from files) or proxy (HTTP behind a proxy that ends TLS)
listen: ":443"           # default :443 (files), :80 (proxy)
relay_listen: ""         # optional: a separate listener of the relay API /edge/v1/… (recommended: only the nodes reach it)
hosts:
  - name: join.acme.org
    cert_file: /var/lib/acme/join.acme.org/fullchain.pem
    key_file: /var/lib/acme/join.acme.org/key.pem
    prefix: ""           # optional: a path prefix of all endpoints except /.well-known/…
networks:
  - host: join.acme.org
    network: prod        # the name in the paths: /n/prod/…
    fingerprint: 033bc0c0…   # the network fingerprint (magrathea admin node list): the trust anchor of the bundles
    listed: true         # in /.well-known/magrathea of the host (default false: only /n/prod/.well-known/magrathea)
proxy:
  trusted: [10.0.0.0/8]  # the forwarded header only from these addresses (the rate limits use the client address)
paths:                   # optional, with {network}
  oidc_callback: /n/{network}/oidc/callback
  backchannel_logout: /n/{network}/oidc/backchannel-logout
  access: /n/{network}/access
limits:                  # for each network
  waiting: 100           # waiting requests
  body: 65536            # bytes
  rate: 20               # requests each second for each client address (burst 40)
  answer_wait: 30s       # the longest wait for a server node
```

SIGHUP reads the configuration again. A changed certificate file is read again at the next connection.

## Attach a network

Both sides must agree: the operator of the edge adds the network to its configuration (`networks`, with the
fingerprint), and an owner or admin of the network attaches it (high):

```sh
magrathea admin edge attach https://join.acme.org/n/prod                       # the web PKI checks the TLS key
magrathea admin edge attach -relay https://10.0.0.5:8443 -spki 5f3a… https://join.acme.org/n/prod
magrathea admin edge list
magrathea admin edge detach https://join.acme.org/n/prod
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
- The web GUI: Advanced, "The edge".

## OIDC through the edge

- **The flow `web`**: a login or an enrollment with a link for a browser on any device (`magrathea login -idp corp
  -web`, `magrathea join -web`). It needs the client `web` of the IdP (`magrathea admin idp put … -web-client <ID>`)
  with the redirect URI `https://<host>[<prefix>]/n/<network>/oidc/callback` (the first attachment of the network;
  keep `paths.oidc_callback` at its default). The edge relays the redirect to a credential node, the node keeps the
  code (sealed, 10 minutes) in the state, and the command on the device completes the login.
- **Back-channel logout**: register `https://<host>[<prefix>]/n/<network>/oidc/backchannel-logout` at the IdP. The node
  checks the logout token (the signature of the IdP of its issuer, the audience, the event, the time, the `jti` one
  time only). The sessions of the user (the admin functions, MCP) end; with the logout effect `devices` (the coupling
  `session`), the user lapses (`logout`) until a login. A token with only `sid` does nothing in this release.

## The endpoints

| Path | Content |
|------|---------|
| `/.well-known/magrathea` | the discovery document of the host: the listed networks, each with its descriptor without a token and its manifest chain (signed by the network) |
| `/n/<network>/.well-known/magrathea` | the entry of one network (also a network that is not listed) |
| `/j`, `/n/<network>/j` | the static landing page of a join link (no script; the token stays in the fragment) |
| `/.well-known/assetlinks.json` | Digital Asset Links of the Android app (from release 0.23; `[]` before) |
| `/n/<network>/oidc/callback`, `…/oidc/backchannel-logout` | held until a server node of the network answers (the relay); HTTP 503 without an answer in 30 s |
| `/n/<network>/access` | reserved for a later release: in release 0.22 the access request (`join -request`) goes to the API of the server nodes of the descriptor, and the node answers this path with HTTP 404 |
| `/edge/v1/<host>/<network>/bundle`, `…/poll`, `…/answer/<id>` | the relay API for the server nodes: each request signed with a node key (plans/16) |

- The edge keeps the bundle of a network only when its manifest chain starts at the configured fingerprint and a
  node of its current manifest signed it; it keeps the newest one. A node that is not in the current manifest gets
  HTTP 403 at the relay API.
- An unknown host or network gives HTTP 404. With TLS, the server name of the connection must be the host of the
  request. The pages have a strict Content-Security-Policy; the answers of a node are text, HTML without scripts or
  JSON, and a redirect only to HTTPS.
- The edge sees in transit what the clients and the IdP send to these paths (TLS ends at the edge, or at the proxy in
  the mode `proxy`): its operator is a trusted party for them (plan 32 §4.2).
