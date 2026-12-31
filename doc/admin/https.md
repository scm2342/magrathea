# HTTPS for the web sites of the network

The web sites in the overlay can use HTTPS. Magrathea is not in the TLS connection: the proxy of a Service (refer to
[Kubernetes Services](kubernetes.md)) and the service of a device (refer to [Services of a device](services.md)) send
TCP. The web server or the gateway has the certificates and the keys. Magrathea does not see them.

A public CA does not issue a certificate for a zone such as `home.internal`, and its HTTP check can not reach a web
site that is only in the overlay. Two ways operate:

1. **A private CA** (this page). It needs no public domain and no internet access. The devices must trust the root
   certificate of the CA: an announcement gives it to the users (refer to [A CA certificate for the web
   sites](device-grants.md#a-ca-certificate-for-the-web-sites)).
2. **A public CA with DNS-01**: only when the zone of the network is below a public domain of your organization (for
   example `n.example.org`). cert-manager or the ACME client writes the TXT records at your public DNS provider. The
   names of the certificates are public in the Certificate Transparency logs; a wildcard certificate shows only the
   wildcard.

## The private CA

The key of a CA in a Kubernetes cluster is in a Secret, and many tools and persons can read Secrets. Thus the root
is not in a cluster. The diagram shows the CAs, who signs what, and where the limits are checked:

```mermaid
flowchart TB
    R["Root CA (offline)"]
    A["Announcement with the root<br/>check: server nodes and agent"]
    I["Intermediate CA (Secret)"]
    C["Issuer of the type CA"]
    G["Gateway"]
    U["Browser on a device<br/>check: the chain and the limits"]
    R -->|"signs"| I
    I -->|"its key and its certificate"| C
    C -->|"issues"| G
    R -->|"the root certificate"| A
    A -->|"the user installs it"| U
    U ==>|"HTTPS through the overlay"| G
```

- The root CA is on your computer. Its limits are the zone and the overlay ranges.
- The intermediate CA of the cluster is a Secret in the namespace of the Gateway. Its limits are the names of the
  cluster. It excludes all IP addresses.
- The `Issuer` of cert-manager is in the same namespace. It issues the certificate of the Gateway, for example for
  `*.apps.prod.home.internal`.
- The browser trusts the root, and checks the chain and the limits.

### Set up HTTPS in a cluster

The example is the cluster `prod` of the zone `home.internal`, with the Gateway in the namespace `web`.

Before you start, you must have:

- OpenSSL 3 on your computer.
- The root CA and its announcement. Make the root on your own computer, with the limits of the zone and of the overlay
  ranges: the command is in [A CA certificate for the web sites](device-grants.md#a-ca-certificate-for-the-web-sites).
  Keep the key of the root offline. Give the root certificate to the users with the announcement.
- The CRDs of the Gateway API, installed before cert-manager.
- cert-manager with the Gateway API on: the flag `--enable-gateway-api` of the controller (in the Helm chart of
  cert-manager: `config.enableGatewayAPI: true`). Else cert-manager makes no certificates for a Gateway.

1. **Make an intermediate CA for the cluster**, signed by the root. Its limits are the names of the cluster label
   (`<cluster>.<zone>`) and the free names that the cluster needs. Exclude all IP addresses. Without this exclusion,
   the intermediate has the IP limit of the root: each address of the overlay.

   ```sh
   openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout prod.key -out prod.csr \
     -subj "/CN=prod.home.internal"
   cat > prod.ext <<'EOF'
   basicConstraints=critical,CA:TRUE,pathlen:0
   keyUsage=critical,keyCertSign,cRLSign
   extendedKeyUsage=serverAuth
   nameConstraints=critical,permitted;DNS:prod.home.internal,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::
   subjectKeyIdentifier=hash
   authorityKeyIdentifier=keyid
   EOF
   openssl x509 -req -in prod.csr -CA root.pem -CAkey root.key -days 365 -out prod.pem -extfile prod.ext
   ```

2. **Put the intermediate into a Secret** in the namespace of the Gateway, then delete the local key:

   ```sh
   kubectl -n web create secret tls prod-ca --cert=prod.pem --key=prod.key
   rm prod.key
   ```

3. **Make an `Issuer` of the type `CA`** in that namespace. Use a namespaced `Issuer`, not a `ClusterIssuer`: with a
   `ClusterIssuer`, each person who can make a Certificate in the cluster gets one.

   ```yaml
   apiVersion: cert-manager.io/v1
   kind: Issuer
   metadata:
     name: prod-ca
     namespace: web
   spec:
     ca:
       secretName: prod-ca
   ```

4. **Make the Gateway** with the annotation `cert-manager.io/issuer`, and listeners with a `hostname`,
   `tls.mode: Terminate` and a Secret in `certificateRefs`. A wildcard listener with a wildcard certificate is the
   simple setup: a new route needs no new certificate. This Gateway serves the names below `apps.prod.home.internal`:

   ```yaml
   apiVersion: gateway.networking.k8s.io/v1
   kind: Gateway
   metadata:
     name: web
     namespace: web
     annotations:
       cert-manager.io/issuer: prod-ca
   spec:
     gatewayClassName: eg
     listeners:
       - name: apps
         port: 443
         protocol: HTTPS
         hostname: "*.apps.prod.home.internal"
         tls:
           mode: Terminate
           certificateRefs:
             - name: apps-tls
         allowedRoutes:
           namespaces:
             from: Same
   ```

5. **Give the Service of the Gateway the class of Magrathea.** With Envoy Gateway, an `EnvoyProxy` that the
   GatewayClass names in `parametersRef` sets it:

   ```yaml
   apiVersion: gateway.envoyproxy.io/v1alpha1
   kind: EnvoyProxy
   metadata:
     name: magrathea
     namespace: envoy-gateway-system
   spec:
     provider:
       type: Kubernetes
       kubernetes:
         envoyService:
           type: LoadBalancer
           loadBalancerClass: magrathea.io/lb
           allocateLoadBalancerNodePorts: false
   ```

6. **Check the result.** The names of the routes go into the overlay as in
   [The Gateway API](kubernetes-names.md#the-gateway-api). On a device with the root, run:

   ```sh
   curl --cacert root.pem https://wiki.apps.prod.home.internal/
   ```

   A device with the root in its trust store then opens `https://wiki.apps.prod.home.internal/` in the browser.

A certificate of a web site has no common name, or a common name in the zone: GnuTLS and Windows refuse a common name
of free text under the limits of the root. cert-manager makes certificates for a Gateway without a common name. A web
site for Windows has a DNS name, not only an IP address.

> **Tested** in the VM test `k8s-https` with Envoy Gateway 1.10.1 and cert-manager 1.22.0. Other gateway controllers
> are not tested.

### Renew the intermediate

The intermediate ends after 365 days (`-days 365`). Before the end, sign a new intermediate (step 1) and replace the
Secret `prod-ca` with it.

### A web server outside Kubernetes

> **Not tested:** this part is not in a VM test.

The same recipe applies to a web server on a device or a server. For the site `wiki.desk.alice.home.internal`:

1. Make the intermediate `desk-ca` as in step 1 above, with the limits of the names of that host and the exclusion
   of all IP addresses: `permitted;DNS:desk.alice.home.internal` in `nameConstraints`.
2. Make a certificate for each web site, signed by the intermediate (bash):

   ```sh
   openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout wiki.key -out wiki.csr -subj "/" \
     -addext "subjectAltName=DNS:wiki.desk.alice.home.internal"
   openssl x509 -req -in wiki.csr -CA desk-ca.pem -CAkey desk-ca.key -days 90 -out wiki.pem -copy_extensions copy \
     -extfile <(printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n')
   cat wiki.pem desk-ca.pem > wiki-chain.pem   # the web server sends the certificate and the intermediate
   ```

## Security

- **cert-manager does not know the scope of Magrathea.** Each person who can make a Gateway, a Certificate or a
  CertificateRequest in the namespace of the `Issuer` gets a certificate for each name that the intermediate permits,
  also for a name that Magrathea refused. Use the approval policy of cert-manager (`approver-policy`) with the same
  names as the entry of the namespace in the cluster object (not tested). A name outside the limits of the intermediate
  also gets a certificate from cert-manager, but the devices refuse it.
- A person who reads the Secret of the intermediate can make certificates for the names of that cluster. Without the
  exclusion of the IP addresses, the same person can also make certificates for each address of the overlay. With the
  root in the cluster (the simple recipe of cert-manager: an issuer of the type `SelfSigned` makes the root), the same
  person can make them for the full zone. Use that variant only for a test.
- Thus a compromised cluster is also a risk for the web sites of its part of the zone in the browsers of the users.
- **There is no revocation of an intermediate.** After a compromise, make a new root, publish it as a [new
  version](device-grants.md#a-ca-certificate-for-the-web-sites) of the announcement, and tell the users to remove the
  old root.
- The intermediate ends after 365 days ([Renew the intermediate](#renew-the-intermediate)).
- The trust store of each device enforces the limits of the root, not Magrathea. Refer to [the
  platforms](device-grants.md#the-platforms).

## Limits

- **One policy for each gateway.** The policy of Magrathea selects devices. Each client that reaches the gateway on
  port 443 reaches all routes of it; a host name is not a control. Use one Gateway (one Service, one device in the
  overlay, its own groups) for each level of trust.
- **Names are visible.** Each host that reaches the gateway gets all its names in the zone.
- **All web sites of the zone are one site for cookies.** A zone such as `home.internal` is not in the public suffix
  list of the browsers: each web site of the zone can set a cookie for all of them.
- **No HTTP/3.** The proxies have no UDP.
- **Node ports.** The gateway controller makes the Service: set `allocateLoadBalancerNodePorts: false` in its settings
  (as above). Refer to [Node ports](kubernetes.md#node-ports).
