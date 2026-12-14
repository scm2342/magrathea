# Release 0.47 (plan 56 §12): Kubernetes Services in the overlay. k3s with the image magrathea-k8s; the owner makes
# the cluster object with the issuer and the keys of k3s, and installs the chart with the values of `admin k8s cluster
# show` into a namespace with the Pod Security Standard restricted. A Service with the class magrathea.io/lb gets a
# proxy, a device and an overlay address; the owner (a device with a rule) connects to it. After the deletion of the
# proxy pod, the Service has the same address. The deletion of the Service unpublishes it.
{
  magratheaModule,
  magrathea,
  k8sImage,
  chart,
}:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
  # The backend: busybox httpd with one page.
  backendImage =
    pkgs:
    pkgs.dockerTools.buildImage {
      name = "backend";
      tag = "test";
      copyToRoot = pkgs.buildEnv {
        name = "backend-root";
        paths = [
          pkgs.busybox
          (pkgs.writeTextDir "www/index.html" "hello from the cluster\n")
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
  name = "k8s-services";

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
        environment.systemPackages = [
          pkgs.kubernetes-helm
          pkgs.conntrack-tools
          pkgs.iptables
        ];
      };
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    # The owner with `magrathea up` (as in the VM test edge-k3s).
    owner =
      { pkgs, ... }:
      {
        networking.firewall.trustedInterfaces = [ "mg0" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          magrathea
          pkgs.oath-toolkit
          pkgs.curl
          pkgs.iproute2
        ];
      };
  };

  testScript = ''
    import json
    import re
    import shlex

    KUBE = "KUBECONFIG=/etc/rancher/k3s/k3s.yaml "

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_user(user, cmd):
        return f"su - {user} -c " + shlex.quote(cmd)

    def alice(cmd):
        return owner.succeed(as_user("alice", "magrathea " + cmd))

    def kubectl(cmd):
        return k3s.succeed(KUBE + "k3s kubectl " + cmd)

    def diagnose():
        _, out = k3s.execute(KUBE + "k3s kubectl get pods,svc,statefulsets,networkpolicies -A -o wide; " + KUBE +
                             "k3s kubectl -n magrathea-system describe pods")
        show("cluster", out)
        _, out = k3s.execute(KUBE + "k3s kubectl -n magrathea-system logs -l app.kubernetes.io/name=magrathea-k8s --tail=60")
        show("operator logs", out)
        _, out = k3s.execute(KUBE + "k3s kubectl -n magrathea-system logs -l app.kubernetes.io/name=magrathea-proxy --tail=60 --prefix")
        show("proxy logs", out)
        _, out = k3s.execute(KUBE + "k3s kubectl -n apps get svc web -o yaml")
        show("the Service", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | grep -i k8s | tail -n 40")
        show("server k8s", out)
        _, out = owner.execute(as_user("alice", "magrathea status -peers") + " 2>&1; tail -n 40 /tmp/up.log; "
                               "ss -ulpn; nft list ruleset 2>&1 | grep -E 'counter|udp|drop|policy' | head -40")
        show("owner", out)
        _, out = owner.execute("grep -i -E 'handshake|relay|10.87.0' /tmp/up.log $(find /home/alice/.local/state/magrathea "
                               "-name '*.log' 2>/dev/null) | tail -n 40")
        show("owner nebula", out)
        _, out = k3s.execute("iptables -t nat -S | grep -i -E 'masq|flannel' | head -20; conntrack -L -p udp 2>&1 | head -20")
        show("k3s nat", out)

    start_all()
    for m in (k3s, server, owner):
        m.wait_for_unit("multi-user.target")
    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("k3s, the server node and the owner"):
            k3s.wait_for_unit("k3s.service")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl get nodes | grep -q ' Ready'", timeout=300)
            server.succeed(f"magrathea-server-init -network home -owner alice -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            text = server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip()
            owner.succeed(f"echo '{text}' > /root/owner.mgjoin && chmod 0600 /root/owner.mgjoin")
            owner.succeed("SUDO_USER=alice setsid magrathea up -yes -name owner-pc /root/owner.mgjoin >> /tmp/up.log 2>&1 &")
            owner.wait_until_succeeds("test -s /home/alice/.local/state/magrathea/run/agent.pid", timeout=60)
            owner.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            secret = "/home/alice/totp.secret"
            owner.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_user("alice", "magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert owner.succeed("cat /tmp/setup.rc").strip() == "0", owner.succeed("cat /tmp/setup.out")
            used = owner.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            code = used
            while code == used:
                owner.sleep(5)
                code = owner.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            owner.succeed(f"echo {code} | " + as_user("alice", "magrathea login -password-file /tmp/pass"))

        with subtest("the cluster object with the keys of k3s; the policy"):
            issuer = json.loads(kubectl("get --raw /.well-known/openid-configuration"))["issuer"]
            jwks = kubectl("get --raw /openid/v1/jwks").strip()
            owner.succeed(f"echo {shlex.quote(jwks)} > /home/alice/jwks.json && chown alice /home/alice/jwks.json")
            alice("admin -yes group create k8s-prod")
            alice("admin -yes profile put -name k8s-prod -groups k8s-prod -strict-outbound -outage-budget 24h")
            alice(f"admin -yes k8s cluster put -name prod -issuer {issuer} -jwks-file jwks.json -profile k8s-prod "
                  "-namespace apps")
            owner.succeed(as_user("alice", "printf 'allow from user:alice to group:k8s-prod tcp/80\\n' > policy.mgpolicy"))
            alice("admin -yes policy set policy.mgpolicy")
            # The pods are behind the NAT of k3s, which gives each destination another port: a relay carries the tunnels.
            alice("admin -yes node relay server on")
            out = alice("admin k8s cluster show prod")
            show("cluster show", out)
            values = out.split("The values of the Helm chart magrathea-k8s")[1].split("\n", 1)[1]
            assert "cluster: \"k8c_" in values and "audience: \"magrathea:" in values, values

        with subtest("the chart in a namespace with the Pod Security Standard restricted"):
            kubectl("create namespace magrathea-system")
            kubectl("label namespace magrathea-system pod-security.kubernetes.io/enforce=restricted")
            k3s.succeed(f"cat > /tmp/values.yaml <<'EOF'\n{values}\nEOF")
            image = {"repository": "${k8sImage.imageName}", "tag": "${k8sImage.imageTag}", "pullPolicy": "Never",
                     "unpinned": True}
            k3s.succeed(f"echo {shlex.quote(json.dumps({'image': image}))} > /tmp/image.json")
            k3s.succeed(KUBE + "helm install magrathea-k8s ${chart} -n magrathea-system -f /tmp/values.yaml -f /tmp/image.json")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n magrathea-system rollout status deployment/magrathea-k8s "
                                    "--timeout=10s", timeout=300)

        with subtest("a Service of the class: a proxy, a device, the overlay address"):
            kubectl("create namespace apps")
            kubectl("-n apps create deployment web --image=backend:test --port=8080")
            kubectl("-n apps patch deployment web --type=json -p "
                    + shlex.quote('[{"op":"add","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"Never"}]'))
            svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "web", "namespace": "apps"},
                   "spec": {"type": "LoadBalancer", "loadBalancerClass": "magrathea.io/lb",
                            "allocateLoadBalancerNodePorts": False, "selector": {"app": "web"},
                            "ports": [{"port": 80, "targetPort": 8080}]}}
            k3s.succeed(f"echo {shlex.quote(json.dumps(svc))} > /tmp/svc.json")
            kubectl("apply -f /tmp/svc.json")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n apps get svc web -o jsonpath='{.status.loadBalancer.ingress[0].ip}' "
                                    "| grep -q 10.87.", timeout=600)
            addr = kubectl("-n apps get svc web -o jsonpath='{.status.loadBalancer.ingress[0].ip}'").strip()
            ready = kubectl("-n apps get svc web -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}'").strip()
            assert ready == "True", ready
            out = alice("admin k8s service list")
            show("service list", out)
            assert "apps/web" in out and addr in out, out
            assert "stale" not in out, out

        with subtest("the owner connects to the Service through the overlay"):
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{addr}/ | grep -q 'hello from the cluster'", timeout=180)

        with subtest("the proxy pod is deleted: the same address"):
            kubectl("-n magrathea-system delete pod -l app.kubernetes.io/name=magrathea-proxy --wait=true")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n magrathea-system wait --for=condition=Ready pod "
                                    "-l app.kubernetes.io/name=magrathea-proxy --timeout=10s", timeout=300)
            again = kubectl("-n apps get svc web -o jsonpath='{.status.loadBalancer.ingress[0].ip}'").strip()
            assert again == addr, (again, addr)
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{addr}/ | grep -q 'hello from the cluster'", timeout=180)

        with subtest("the deletion of the Service unpublishes it"):
            kubectl("-n apps delete svc web")
            owner.wait_until_succeeds(as_user("alice", "magrathea admin k8s service list") + " | grep -q 'No published'",
                                      timeout=300)
            k3s.wait_until_succeeds("! " + KUBE + "k3s kubectl -n magrathea-system get statefulsets -o name | grep -q .",
                                    timeout=300)
    except Exception:
        diagnose()
        raise
  '';
}
