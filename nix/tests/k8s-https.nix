# Release 0.51 (plan 59 §9): HTTPS for the web sites of a cluster with the recipe of doc/admin/https.md. k3s with
# Envoy Gateway and cert-manager from pinned images; the root CA on the computer of the admin (the laptop), with the
# limits of the zone; an intermediate CA for the part of the cluster as a Secret; an Issuer of the type CA; a Gateway
# with a wildcard listener. A device reaches the route through its name with `curl --cacert` and the root. A listener
# for a name outside the limits of the intermediate gets a certificate from cert-manager (cert-manager does not know
# the limits), and the client refuses it.
{
  magratheaModule,
  magrathea,
  k8sImage,
  chart,
  images,
  certManager,
  envoyGateway,
}:
let
  # The backend of the route: busybox httpd with one page.
  backendImage =
    pkgs:
    pkgs.dockerTools.buildImage {
      name = "backend";
      tag = "test";
      copyToRoot = pkgs.buildEnv {
        name = "backend-root";
        paths = [
          pkgs.busybox
          (pkgs.writeTextDir "www/index.html" "hello over https\n")
        ];
      };
      config.Cmd = [
        "httpd"
        "-f"
        "-p"
        "8080"
        "-h"
        "/www"
      ];
    };
in
{
  name = "k8s-https";

  nodes = {
    k3s =
      { pkgs, ... }:
      {
        virtualisation.memorySize = 6144;
        virtualisation.diskSize = 16384;
        virtualisation.cores = 4;
        networking.firewall.enable = false;
        services.k3s = {
          enable = true;
          role = "server";
          extraFlags = [
            "--write-kubeconfig-mode=0644"
            "--disable=metrics-server"
            "--disable=traefik"
          ];
          images = [
            pkgs.k3s.airgap-images
            k8sImage
            (backendImage pkgs)
          ]
          ++ builtins.attrValues images;
        };
        environment.systemPackages = [ pkgs.kubernetes-helm ];
      };
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    # The laptop of the owner: the computer of the admin with the offline root, and a device with a rule to the cluster.
    laptop =
      { pkgs, ... }:
      {
        imports = [ magratheaModule ];
        services.magrathea.package = magrathea;
        services.resolved.enable = true;
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.curl
          pkgs.openssl
        ];
      };
  };

  testScript = ''
    import json
    import re
    import shlex

    KUBE = "KUBECONFIG=/etc/rancher/k3s/k3s.yaml "
    ZONE = "home.internal"
    SITE = f"wiki.apps.prod.{ZONE}"
    EVIL = f"evil.{ZONE}"
    GW = "-n envoy-gateway-system get svc -l gateway.envoyproxy.io/owning-gateway-name=web"

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def alice(cmd):
        return laptop.succeed(as_alice("magrathea " + cmd))

    def kubectl(cmd):
        return k3s.succeed(KUBE + "k3s kubectl " + cmd)

    def apply(obj):
        k3s.succeed(f"echo {shlex.quote(json.dumps(obj))} > /tmp/obj.json")
        return kubectl("apply -f /tmp/obj.json")

    def copy_join(text, machine, path):
        text = text.strip()
        assert "'" not in text
        machine.succeed(f"echo '{text}' > {path}")

    def diagnose():
        _, out = k3s.execute(KUBE + "k3s kubectl get pods,svc,gateways,httproutes,certificates,certificaterequests -A "
                             "-o wide; " + KUBE + "k3s kubectl get events -A --sort-by=.lastTimestamp | tail -n 60")
        show("cluster", out)
        _, out = k3s.execute(KUBE + "k3s kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.name}: "
                             "{.spec.containers[*].image}{\"\\n\"}{end}'")
        show("images", out)
        _, out = k3s.execute(KUBE + "k3s kubectl -n web get gateway web -o yaml; " + KUBE +
                             "k3s kubectl -n web get certificates -o yaml")
        show("the Gateway and the certificates", out)
        _, out = k3s.execute(KUBE + "k3s kubectl -n magrathea-system logs -l app.kubernetes.io/name=magrathea-k8s --tail=60; "
                             + KUBE + "k3s kubectl -n cert-manager logs deploy/cert-manager --tail=40; "
                             + KUBE + "k3s kubectl -n envoy-gateway-system logs deploy/envoy-gateway --tail=40")
        show("operator, cert-manager and envoy-gateway logs", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | grep -i k8s | tail -n 30")
        show("server k8s", out)
        _, out = laptop.execute("journalctl -u magrathea-agent --no-pager | tail -n 25; cat /var/lib/magrathea/current/dns.json")
        show("laptop agent and dns.json", out)

    start_all()
    for m in (k3s, server, laptop):
        m.wait_for_unit("multi-user.target")
    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("k3s with Envoy Gateway and cert-manager (Gateway API on); the server node; the owner"):
            k3s.wait_for_unit("k3s.service")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl get nodes | grep -q ' Ready'", timeout=300)
            kubectl("apply --server-side -f ${envoyGateway}")
            kubectl("apply -f ${certManager}")
            kubectl("-n cert-manager patch deployment cert-manager --type=json -p "
                    + shlex.quote('[{"op":"add","path":"/spec/template/spec/containers/0/args/-",'
                                  '"value":"--enable-gateway-api"}]'))
            server.succeed(f"magrathea-server-init -network home -owner alice -node-name n1 -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            copy_join(server.succeed("cat /var/lib/magrathea-server/owner.mgjoin"), laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'a long password of alice' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out /home/alice/totp setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s /home/alice/totp && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat /home/alice/totp) > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            code = used
            while code == used:
                laptop.sleep(5)
                code = laptop.succeed("oathtool --totp -b $(cat /home/alice/totp)").strip()
            laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))
            for d in ("envoy-gateway-system/envoy-gateway", "cert-manager/cert-manager",
                      "cert-manager/cert-manager-webhook", "cert-manager/cert-manager-cainjector"):
                ns, name = d.split("/")
                k3s.wait_until_succeeds(KUBE + f"k3s kubectl -n {ns} rollout status deployment/{name} --timeout=10s",
                                        timeout=600)

        with subtest("the cluster object with the Gateway API, the policy, the chart"):
            issuer = json.loads(kubectl("get --raw /.well-known/openid-configuration"))["issuer"]
            jwks = kubectl("get --raw /openid/v1/jwks").strip()
            laptop.succeed(f"echo {shlex.quote(jwks)} > /home/alice/jwks.json && chown alice /home/alice/jwks.json")
            alice("admin -yes group create k8s-prod")
            alice("admin -yes profile put -name k8s-prod -groups k8s-prod -strict-outbound -outage-budget 24h")
            alice(f"admin -yes k8s cluster put -name prod -issuer {issuer} -jwks-file jwks.json -profile k8s-prod "
                  "-free-label apps -gateway-api on "
                  "-namespace envoy-gateway-system:::kind=controller "
                  "-namespace 'web::*.apps'")
            laptop.succeed(as_alice("printf 'allow from user:alice to group:k8s-prod tcp/443\\n' > policy.mgpolicy"))
            alice("admin -yes policy set policy.mgpolicy")
            alice("admin -yes node relay n1 on")
            out = alice("admin k8s cluster show prod")
            values = out.split("The values of the Helm chart magrathea-k8s")[1].split("\n", 1)[1]
            kubectl("create namespace magrathea-system")
            kubectl("label namespace magrathea-system pod-security.kubernetes.io/enforce=restricted")
            k3s.succeed(f"cat > /tmp/values.yaml <<'EOF'\n{values}\nEOF")
            extra = {"image": {"repository": "${k8sImage.imageName}", "tag": "${k8sImage.imageTag}",
                               "pullPolicy": "Never", "unpinned": True},
                     "gatewayAPI": {"enabled": True}}
            k3s.succeed(f"echo {shlex.quote(json.dumps(extra))} > /tmp/extra.json")
            k3s.succeed(KUBE + "helm install magrathea-k8s ${chart} -n magrathea-system -f /tmp/values.yaml -f /tmp/extra.json")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n magrathea-system rollout status deployment/magrathea-k8s "
                                    "--timeout=10s", timeout=300)

        with subtest("the recipe: the offline root on the laptop, the intermediate of the cluster in a Secret, an Issuer"):
            laptop.succeed(
                "cd /tmp && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key "
                "-out root.pem -days 30 -subj '/CN=Root of home.internal' "
                "-addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' "
                "-addext 'extendedKeyUsage=serverAuth' "
                f"-addext 'nameConstraints=critical,permitted;DNS:{ZONE},permitted;IP:10.87.0.0/255.255.0.0'")
            laptop.succeed(
                "cd /tmp && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout prod.key "
                "-out prod.csr -subj '/CN=prod.home.internal' && "
                "printf 'basicConstraints=critical,CA:TRUE,pathlen:0\\nkeyUsage=critical,keyCertSign,cRLSign\\n"
                "extendedKeyUsage=serverAuth\\n"
                f"nameConstraints=critical,permitted;DNS:prod.{ZONE},excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"
                "\\nsubjectKeyIdentifier=hash\\n"
                "authorityKeyIdentifier=keyid\\n' > prod.ext && "
                "openssl x509 -req -in prod.csr -CA root.pem -CAkey root.key -days 30 -out prod.pem -extfile prod.ext")
            show("the intermediate", laptop.succeed("openssl x509 -in /tmp/prod.pem -noout -text | head -n 40"))
            # S-440: the intermediate signs no certificate for an IP address (the root permits the overlay range).
            laptop.succeed(
                "cd /tmp && openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ipleaf.key "
                "-out ipleaf.csr -subj '/CN=ip' && printf 'subjectAltName=IP:10.87.0.5\\n' > ipleaf.ext && "
                "openssl x509 -req -in ipleaf.csr -CA prod.pem -CAkey prod.key -days 5 -out ipleaf.pem "
                "-extfile ipleaf.ext")
            laptop.fail("openssl verify -CAfile /tmp/root.pem -untrusted /tmp/prod.pem /tmp/ipleaf.pem")
            root = laptop.succeed("cat /tmp/root.pem")
            k3s.succeed(f"echo {shlex.quote(laptop.succeed('cat /tmp/prod.pem'))} > /tmp/prod.pem")
            k3s.succeed(f"echo {shlex.quote(laptop.succeed('cat /tmp/prod.key'))} > /tmp/prod.key")
            kubectl("create namespace web")
            kubectl("-n web create secret tls prod-ca --cert=/tmp/prod.pem --key=/tmp/prod.key")
            k3s.succeed("rm /tmp/prod.key")
            issuer_obj = {"apiVersion": "cert-manager.io/v1", "kind": "Issuer",
                          "metadata": {"name": "prod-ca", "namespace": "web"},
                          "spec": {"ca": {"secretName": "prod-ca"}}}
            k3s.succeed(f"echo {shlex.quote(json.dumps(issuer_obj))} > /tmp/issuer.json")
            # The webhook of cert-manager can need some seconds after its rollout.
            k3s.wait_until_succeeds(KUBE + "k3s kubectl apply -f /tmp/issuer.json", timeout=180)
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n web get issuer prod-ca -o "
                                    "jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}' | grep -q True",
                                    timeout=120)

        with subtest("the Gateway: a wildcard listener, a listener outside the limits, the routes"):
            apply({"apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "EnvoyProxy",
                   "metadata": {"name": "magrathea", "namespace": "envoy-gateway-system"},
                   "spec": {"provider": {"type": "Kubernetes", "kubernetes": {
                       "envoyDeployment": {"container": {"image": "docker.io/envoyproxy/envoy:distroless-v1.40.2"}},
                       "envoyService": {"type": "LoadBalancer", "loadBalancerClass": "magrathea.io/lb",
                                        "allocateLoadBalancerNodePorts": False}}}}})
            apply({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "metadata": {"name": "eg"},
                   "spec": {"controllerName": "gateway.envoyproxy.io/gatewayclass-controller",
                            "parametersRef": {"group": "gateway.envoyproxy.io", "kind": "EnvoyProxy",
                                              "name": "magrathea", "namespace": "envoy-gateway-system"}}})

            def listener(name, host):
                return {"name": name, "port": 443, "protocol": "HTTPS", "hostname": host,
                        "tls": {"mode": "Terminate", "certificateRefs": [{"name": f"{name}-tls"}]},
                        "allowedRoutes": {"namespaces": {"from": "Same"}}}

            apply({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                   "metadata": {"name": "web", "namespace": "web", "annotations": {"cert-manager.io/issuer": "prod-ca"}},
                   "spec": {"gatewayClassName": "eg",
                            "listeners": [listener("apps", f"*.apps.prod.{ZONE}"), listener("evil", EVIL)]}})
            kubectl("-n web create deployment wiki --image=backend:test --port=8080")
            kubectl("-n web patch deployment wiki --type=json -p "
                    + shlex.quote('[{"op":"add","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"Never"}]'))
            kubectl("-n web expose deployment wiki --port=80 --target-port=8080")
            for name, host in (("wiki", SITE), ("evil", EVIL)):
                apply({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                       "metadata": {"name": name, "namespace": "web"},
                       "spec": {"parentRefs": [{"name": "web"}], "hostnames": [host],
                                "rules": [{"backendRefs": [{"name": "wiki", "port": 80}]}]}})
            for cert in ("apps-tls", "evil-tls"):
                k3s.wait_until_succeeds(KUBE + f"k3s kubectl -n web get certificate {cert} -o "
                                        "jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}' | grep -q True",
                                        timeout=300)
            k3s.wait_until_succeeds(KUBE + "k3s kubectl " + GW + " -o "
                                    "jsonpath='{.items[0].status.loadBalancer.ingress[0].ip}' | grep -q 10.87.",
                                    timeout=600)
            addr = kubectl(GW + " -o jsonpath='{.items[0].status.loadBalancer.ingress[0].ip}'").strip()
            out = alice("admin k8s service list prod")
            show("services", out)

        with subtest("the laptop reaches the web site with the root of the network"):
            laptop.wait_until_succeeds(f"resolvectl query --cache=no --legend=no {SITE} | grep -qw {addr}", timeout=300)
            laptop.succeed(f"echo {shlex.quote(root)} > /tmp/root-copy.pem")
            laptop.wait_until_succeeds(f"curl -sS --max-time 5 --cacert /tmp/root-copy.pem https://{SITE}/ "
                                       "| grep -q 'hello over https'", timeout=300)
            out = laptop.succeed(f"curl -sSv --max-time 5 --cacert /tmp/root-copy.pem https://{SITE}/ 2>&1")
            show("curl of the web site", out)
            rc, out = laptop.execute(f"curl -sS --max-time 5 https://{SITE}/ 2>&1")
            show("curl without the root", out)
            assert rc == 60, (rc, out)

        with subtest("a certificate of cert-manager outside the limits of the intermediate: the client refuses it"):
            out = laptop.succeed(f"curl -sSk --max-time 5 --resolve {EVIL}:443:{addr} https://{EVIL}/")
            assert "hello over https" in out, out  # the gateway serves the name; only the check of the client fails
            rc, out = laptop.execute(f"curl -sS --max-time 5 --cacert /tmp/root-copy.pem --resolve {EVIL}:443:{addr} "
                                     f"https://{EVIL}/ 2>&1")
            show("curl of a name outside the limits", out)
            assert rc == 60 and "permitted subtree violation" in out, (rc, out)
            # The name is outside the scope of the namespace: Magrathea does not publish it.
            rc, _ = laptop.execute(f"resolvectl query --cache=no --legend=no {EVIL}")
            assert rc != 0
    except Exception:
        diagnose()
        raise
  '';
}
