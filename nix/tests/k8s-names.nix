# Release 0.51 (plan 59 §9): the names of a Kubernetes Service from the Gateway API. k3s with the CRDs of the Gateway
# API (no gateway controller: the test writes the status of the routes); the chart with gatewayAPI.enabled; a
# controller namespace with the Service of a Gateway and the labels of Envoy Gateway. The names of the routes of two
# namespaces with their scope; a route of a namespace without an entry gets an Event; a wildcard name of the
# annotation resolves on a device with a rule and not on a device without it; a backend reads the PROXY header
# (magrathea.io/proxy-protocol); gateway_api off removes the names of the routes.
{
  magratheaModule,
  magrathea,
  k8sImage,
  chart,
  gatewayCRDs,
}:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
    services.resolved.enable = true;
  };
  # The pods of the "gateway": busybox httpd with one page.
  backendImage =
    pkgs:
    pkgs.dockerTools.buildImage {
      name = "backend";
      tag = "test";
      copyToRoot = pkgs.buildEnv {
        name = "backend-root";
        paths = [
          pkgs.busybox
          pkgs.socat # the backend that keeps the first bytes of each connection (the PROXY header)
          (pkgs.writeTextDir "www/index.html" "hello from the gateway\n")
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
  name = "k8s-names";

  nodes = {
    k3s =
      { pkgs, ... }:
      {
        virtualisation.memorySize = 4096;
        virtualisation.diskSize = 8192;
        virtualisation.cores = 2;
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
          ];
        };
        environment.systemPackages = [ pkgs.kubernetes-helm ];
      };
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
    };
    # The laptop of the owner: a rule to the group of the cluster.
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.curl
        ];
      };
    # A device of a profile without a rule to the cluster.
    db = {
      imports = [ common ];
      services.magrathea.agent.enable = true;
    };
  };

  testScript = ''
    import json
    import re
    import shlex

    KUBE = "KUBECONFIG=/etc/rancher/k3s/k3s.yaml "
    ZONE = "home.internal"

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

    def resolves(m, name, want, timeout=180):
        m.wait_until_succeeds(f"resolvectl query --cache=no --legend=no {name} | grep -qw {want}", timeout=timeout)

    def unknown(m, name, timeout=180):
        m.wait_until_succeeds(f"! resolvectl query --cache=no --legend=no {name}", timeout=timeout)

    def svc_status(path):
        return kubectl("-n envoy-gateway-system get svc envoy-web -o jsonpath=" + shlex.quote(path)).strip()

    def diagnose():
        _, out = k3s.execute(KUBE + "k3s kubectl get pods,svc,gateways,httproutes -A -o wide; " + KUBE +
                             "k3s kubectl get events -A --field-selector involvedObject.kind=HTTPRoute")
        show("cluster", out)
        _, out = k3s.execute(KUBE + "k3s kubectl -n magrathea-system logs -l app.kubernetes.io/name=magrathea-k8s --tail=80")
        show("operator logs", out)
        _, out = k3s.execute(KUBE + "k3s kubectl -n envoy-gateway-system get svc envoy-web -o yaml")
        show("the Service", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | grep -i k8s | tail -n 40")
        show("server k8s", out)
        for m in (laptop, db):
            _, out = m.execute("journalctl -u magrathea-agent --no-pager | tail -n 25; cat /var/lib/magrathea/current/dns.json")
            show(f"{m.name} agent and dns.json", out)

    start_all()
    for m in (k3s, server, laptop, db):
        m.wait_for_unit("multi-user.target")
    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("k3s with the CRDs of the Gateway API, the server node, the owner, a device without a rule"):
            k3s.wait_for_unit("k3s.service")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl get nodes | grep -q ' Ready'", timeout=300)
            kubectl("apply --server-side -f ${gatewayCRDs}")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl get --raw /apis/gateway.networking.k8s.io/v1 | grep -q httproutes",
                                    timeout=120)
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
            alice("admin -yes profile put -name servers")
            alice("admin -yes token create -profile servers -out /tmp/db.mgjoin")
            copy_join(laptop.succeed("cat /tmp/db.mgjoin"), db, "/tmp/db.mgjoin")
            db.succeed("magrathea-join -yes -name db /tmp/db.mgjoin")
            db.wait_until_succeeds("ip -4 addr show dev mg0 | grep -q 10.87", timeout=60)

        with subtest("the cluster object: a controller namespace, the kinds, free labels, a wildcard, the Gateway API"):
            issuer = json.loads(kubectl("get --raw /.well-known/openid-configuration"))["issuer"]
            jwks = kubectl("get --raw /openid/v1/jwks").strip()
            laptop.succeed(f"echo {shlex.quote(jwks)} > /home/alice/jwks.json && chown alice /home/alice/jwks.json")
            alice("admin -yes group create k8s-prod")
            alice("admin -yes profile put -name k8s-prod -groups k8s-prod -strict-outbound -outage-budget 24h")
            alice(f"admin -yes k8s cluster put -name prod -issuer {issuer} -jwks-file jwks.json -profile k8s-prod "
                  "-free-label apps -free-label wild -gateway-api on "
                  "-namespace envoy-gateway-system:::kind=controller "
                  "-namespace 'team-a::*.apps:wildcards=wild' "
                  "-namespace team-b::shop.apps:kind=routes")
            laptop.succeed(as_alice("printf 'allow from user:alice to group:k8s-prod tcp/80\\n' > policy.mgpolicy"))
            alice("admin -yes policy set policy.mgpolicy")
            alice("admin -yes node relay n1 on")
            out = alice("admin k8s cluster show prod")
            show("cluster show", out)
            values = out.split("The values of the Helm chart magrathea-k8s")[1].split("\n", 1)[1]

        with subtest("the chart with gatewayAPI.enabled"):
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

        with subtest("a Gateway and its routes; the test writes the status as a controller"):
            for ns in ("envoy-gateway-system", "team-a", "team-b", "team-c"):
                kubectl(f"create namespace {ns}")
            apply({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass", "metadata": {"name": "test"},
                   "spec": {"controllerName": "example.com/gateway-controller"}})
            apply({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                   "metadata": {"name": "web", "namespace": "team-a"},
                   "spec": {"gatewayClassName": "test", "listeners": [
                       {"name": "http", "port": 80, "protocol": "HTTP",
                        "allowedRoutes": {"namespaces": {"from": "All"}}}]}})

            def route(ns, name, host):
                apply({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                       "metadata": {"name": name, "namespace": ns},
                       "spec": {"parentRefs": [{"name": "web", "namespace": "team-a"}],
                                "hostnames": [f"{host}.prod.{ZONE}"]}})
                gen = int(kubectl(f"-n {ns} get httproute {name} -o jsonpath='{{.metadata.generation}}'").strip())
                status = {"status": {"parents": [{
                    "parentRef": {"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "web",
                                  "namespace": "team-a"},
                    "controllerName": "example.com/gateway-controller",
                    "conditions": [{"type": "Accepted", "status": "True", "reason": "Accepted", "message": "",
                                    "observedGeneration": gen, "lastTransitionTime": "2026-12-19T00:00:00Z"}]}]}}
                kubectl(f"-n {ns} patch httproute {name} --subresource=status --type=merge -p "
                        + shlex.quote(json.dumps(status)))

            route("team-a", "wiki", "wiki.apps")
            route("team-b", "shop", "shop.apps")
            route("team-c", "nope", "nope.apps")  # team-c has no entry in the cluster object

        with subtest("the Service of the Gateway without the labels: GatewayRequired"):
            kubectl("-n envoy-gateway-system create deployment envoy-web --image=backend:test --port=8080")
            kubectl("-n envoy-gateway-system patch deployment envoy-web --type=json -p "
                    + shlex.quote('[{"op":"add","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"Never"}]'))
            svc = {"apiVersion": "v1", "kind": "Service",
                   "metadata": {"name": "envoy-web", "namespace": "envoy-gateway-system",
                                "annotations": {"magrathea.io/hostnames": f"*.wild.prod.{ZONE}"}},
                   "spec": {"type": "LoadBalancer", "loadBalancerClass": "magrathea.io/lb",
                            "allocateLoadBalancerNodePorts": False, "selector": {"app": "envoy-web"},
                            "ports": [{"port": 80, "targetPort": 8080}]}}
            apply(svc)
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n envoy-gateway-system get svc envoy-web -o "
                                    "jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}' | grep -q GatewayRequired",
                                    timeout=180)

        with subtest("with the labels of Envoy Gateway: the scope of team-a, the names of the routes"):
            svc["metadata"]["labels"] = {"gateway.envoyproxy.io/owning-gateway-name": "web",
                                         "gateway.envoyproxy.io/owning-gateway-namespace": "team-a"}
            apply(svc)
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n envoy-gateway-system get svc envoy-web -o "
                                    "jsonpath='{.status.loadBalancer.ingress[0].ip}' | grep -q 10.87.", timeout=600)
            addr = svc_status("{.status.loadBalancer.ingress[0].ip}")
            out = alice("admin k8s service show prod envoy-gateway-system/envoy-web")
            show("service show", out)
            for want in ("wiki.apps.prod", "HTTPRoute/wiki", "shop.apps.prod", "HTTPRoute/shop", "*.wild.prod"):
                assert want in out, (want, out)
            assert "nope.apps" in out, out  # refused: the namespace has no entry
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n team-c get events --field-selector "
                                    "involvedObject.kind=HTTPRoute,involvedObject.name=nope,reason=NameNotPermitted "
                                    "-o name | grep -q .", timeout=180)
            cond = svc_status("{.status.conditions[?(@.type==\"NameNotPermitted\")].message}")
            assert "nope.apps.prod" in cond, cond

        with subtest("the names resolve on the laptop (a rule), the wildcard not on db (no rule)"):
            resolves(laptop, f"wiki.apps.prod.{ZONE}", addr)
            resolves(laptop, f"shop.apps.prod.{ZONE}", addr)
            resolves(laptop, f"anything.wild.prod.{ZONE}", addr)
            unknown(db, f"anything.wild.prod.{ZONE}", timeout=30)
            unknown(db, f"wiki.apps.prod.{ZONE}", timeout=30)

        with subtest("magrathea.io/proxy-protocol v2: the backend reads the PROXY header with the address of the laptop"):
            kubectl("-n team-a create deployment pp --image=backend:test -- sh -c "
                    + shlex.quote("mkdir -p /tmp && socat -u TCP-LISTEN:8080,reuseaddr,fork CREATE:/tmp/in"))
            kubectl("-n team-a patch deployment pp --type=json -p "
                    + shlex.quote('[{"op":"add","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"Never"}]'))
            apply({"apiVersion": "v1", "kind": "Service",
                   "metadata": {"name": "pp", "namespace": "team-a",
                                "annotations": {"magrathea.io/proxy-protocol": "v2"}},
                   "spec": {"type": "LoadBalancer", "loadBalancerClass": "magrathea.io/lb",
                            "allocateLoadBalancerNodePorts": False, "selector": {"app": "pp"},
                            "ports": [{"port": 80, "targetPort": 8080}]}})
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n team-a get svc pp -o "
                                    "jsonpath='{.status.loadBalancer.ingress[0].ip}' | grep -q 10.87.", timeout=600)
            pp = kubectl("-n team-a get svc pp -o jsonpath='{.status.loadBalancer.ingress[0].ip}'").strip()
            m = re.search(r"inet (10\.87\.\S+)/", laptop.succeed("ip -4 -o addr show dev mg0"))
            assert m is not None
            laptop_ip = m.group(1)
            want = ("0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a 21 11 00 0c "
                    + " ".join(f"{int(x):02x}" for x in laptop_ip.split(".")) + " "
                    + " ".join(f"{int(x):02x}" for x in pp.split(".")))
            got = ""
            for _ in range(90):
                laptop.execute(f"curl -s --max-time 2 -d hello http://{pp}/")
                _, got = k3s.execute(KUBE + "k3s kubectl -n team-a exec deploy/pp -- od -An -tx1 -N 24 /tmp/in")
                got = " ".join(got.split())
                if got.startswith(want):
                    break
                laptop.sleep(2)
            show("the first bytes at the backend", got)
            if not got.startswith(want):
                _, out = laptop.execute(f"curl -sv --max-time 5 -d hello http://{pp}/ 2>&1")
                show("curl", out)
                _, out = k3s.execute(KUBE + "k3s kubectl -n magrathea-system logs -l app.kubernetes.io/name=magrathea-proxy "
                                     "--tail=40 --prefix; " + KUBE + "k3s kubectl -n team-a logs deploy/pp --tail=20")
                show("proxy and backend logs", out)
            assert got.startswith(want), (got, want)

        with subtest("gateway_api off: the names of the routes go, the wildcard of the annotation stays"):
            alice("admin -yes k8s cluster put -name prod -gateway-api off")
            unknown(laptop, f"wiki.apps.prod.{ZONE}")
            resolves(laptop, f"anything.wild.prod.{ZONE}", addr)
    except Exception:
        diagnose()
        raise
  '';
}
