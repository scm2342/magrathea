# Release 0.47 (plan 56 §12): Kubernetes Services in the overlay. k3s with the image magrathea-k8s; the owner makes
# the cluster object with the issuer and the keys of k3s, and installs the chart with the values of `admin k8s cluster
# show` into a namespace with the Pod Security Standard restricted. A Service with the class magrathea.io/lb gets a
# proxy, a device and an overlay address; the owner (a device with a rule) connects to it. After the deletion of the
# proxy pod, the Service has the same address. The deletion of the Service unpublishes it.
# Release 0.54 (plan 66 step h): the identity of the caller. The Deployment of doc/admin/kubernetes-caller-identity.md
# (the sidecar) as it is in the page (only the two image names and the fingerprint change), and the Python example of
# doc/admin/service-identity-library.md (the library in the mode TCP) as a second backend. The statement of the
# enrollment (the guarded signer of the server node) verifies; the backend sees the login, the device, the groups and
# the overlay address of the caller; a header used again (from the node and from a pod) and the false headers of the
# probe are refused; a group change closes the open connection; after a rotation of the node keys the proxy renews
# early, and the sidecar accepts the new statement.
# Release 0.60 (plan 77 step g, ADR-0104): the network starts in the past (lib/warm-up.nix; k3s has the real time), so
# the warm-up has ended when the proxies enroll. The Services have the mode certificate, and the owner has no row. With
# the keys of the proxies in Secrets, a proxy that starts without the server process gives the kind unknown, and the
# identity again after the start of the server process.
{
  magratheaModule,
  magrathea,
  k8sImage,
  chart,
  serviceidLib,
  kubernetesPage,
  libraryPage,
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
  # The Deployment of the page "A Deployment with the sidecar", as it is: only the image of the sidecar (the test image,
  # not the digest of a release) and the image of the backend change; the test puts in the fingerprint at run time.
  gitlabYaml =
    pkgs:
    pkgs.runCommand "gitlab.yaml" { } ''
      awk '/^### A Deployment with the sidecar$/ { s = 1 } s && /^```yaml$/ { f = 1; next } f && /^```$/ { exit } f' \
        ${kubernetesPage} > raw.yaml
      # S-520: the pin is literal in the pod template; the test puts the fingerprint of the network in at run time.
      for old in 'ghcr.io/scm2342/magrathea-k8s@sha256:<digest>' 'registry.example.com/gitlab-frontend:1.0' \
        '-network=<fingerprint>'; do
        [ "$(grep -cF "$old" raw.yaml)" = 1 ] || { echo "the page has not one $old"; exit 1; }
      done
      sed -e 's|ghcr.io/scm2342/magrathea-k8s@sha256:<digest>|${k8sImage.imageName}:${k8sImage.imageTag}|' \
        -e 's|registry.example.com/gitlab-frontend:1.0|idbackend:test|' raw.yaml > $out
      grep -q 'kind: Deployment' $out
      if grep -q configMapKeyRef $out; then echo "the page takes a value from a ConfigMap"; exit 1; fi
    '';
  # The NetworkPolicy of the page for the port of the sidecar (S-524), as it is.
  gitlabPolicy =
    pkgs:
    pkgs.runCommand "gitlab-policy.yaml" { } ''
      awk '/^<!-- example: sidecar-networkpolicy -->$/ { s = 1; next } s && /^```yaml$/ { f = 1; next } f && /^```$/ { exit } f' \
        ${kubernetesPage} > $out
      grep -q 'kind: NetworkPolicy' $out
    '';
  # Sends a header (base64) and a request; prints the number of the bytes of the answer (0: the connection closed).
  sendHeader = builtins.toFile "send-header.py" ''
    import base64, socket, sys
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 5)
    s.sendall(base64.b64decode(sys.argv[3]) + b"GET / HTTP/1.0\r\n\r\n")
    s.settimeout(15)
    d = b""
    try:
        while True:
            c = s.recv(4096)
            if not c:
                break
            d += c
    except OSError as e:
        print("error", e)
    print("answer", len(d), "bytes", d[:200])
  '';
  # The backends of the identity: the backend behind the sidecar (k8s-identity-backend.py, the default command), the
  # Python example of the library page (serviceid_server.py, as it is) with the library, and busybox.
  idbackendImage =
    pkgs:
    let
      example = pkgs.runCommand "serviceid_server.py" { } ''
        mkdir -p $out/app
        awk '/^<!-- example: serviceid_server.py -->$/ { s = 1; next } s && /^```python$/ { f = 1; next } f && /^```$/ { exit } f' \
          ${libraryPage} > $out/app/serviceid_server.py
        grep -q 'def main' $out/app/serviceid_server.py
        cp ${./k8s-identity-backend.py} $out/app/k8s-identity-backend.py
        cp ${sendHeader} $out/app/send-header.py
      '';
    in
    pkgs.dockerTools.buildImage {
      name = "idbackend";
      tag = "test";
      copyToRoot = pkgs.buildEnv {
        name = "idbackend-root";
        paths = [
          pkgs.busybox
          pkgs.python3
          serviceidLib
          example
        ];
      };
      config = {
        Cmd = [
          "python3"
          "-u"
          "/app/k8s-identity-backend.py"
        ];
        Env = [
          "PATH=/bin"
          "LD_LIBRARY_PATH=/lib"
        ];
      };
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
            (idbackendImage pkgs)
          ];
        };
        environment.etc."gitlab.yaml".source = gitlabYaml pkgs;
        environment.etc."gitlab-policy.yaml".source = gitlabPolicy pkgs;
        environment.etc."send-header.py".source = sendHeader;
        environment.systemPackages = [
          pkgs.kubernetes-helm
          pkgs.conntrack-tools
          pkgs.iptables
          pkgs.tcpdump
          pkgs.python3
          pkgs.curl
        ];
      };
    server =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        environment.systemPackages = [ pkgs.sqlite ]; # lib/warm-up.nix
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

    ${import ./lib/warm-up.nix}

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
        _, out = k3s.execute(KUBE + "k3s kubectl -n tools get pods,svc,configmaps -o wide; " + KUBE +
                             "k3s kubectl -n tools describe pods | tail -n 60; for c in gitlab magrathea-serviceid; do "
                             + KUBE + "k3s kubectl -n tools logs deploy/gitlab -c $c --tail=40; done; " + KUBE +
                             "k3s kubectl -n tools logs deploy/pyid --tail=40; " + KUBE +
                             "k3s kubectl -n tools get svc -o yaml | grep -A4 -E 'type: Identity'")
        show("tools", out)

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
            clock_back(server, owner)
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
            # The end of the warm-up. The owner has no units: `down`, the clock, then `up` again.
            owner.succeed(as_user("alice", "magrathea down"))
            owner.wait_until_fails("pgrep -f '[m]agrathea up'", timeout=60)
            end_warm_up(server)
            owner.succeed(f"date -s '+{WARM_UP_DAYS} days'")
            owner.succeed("SUDO_USER=alice setsid magrathea up >> /tmp/up.log 2>&1 &")
            owner.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=300)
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
            m = re.search(r'fingerprint: "([0-9a-f]{64})"', values)
            assert m is not None, values
            network = m.group(1)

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

        # Plan 66 step (h): the identity of the caller.
        used_codes = [used, code]

        def login(step_up=False):
            c = owner.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            while c in used_codes:
                owner.sleep(5)
                c = owner.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            used_codes.append(c)
            flag = "-step-up " if step_up else ""
            owner.succeed(f"echo {c} | " + as_user("alice", f"magrathea login {flag}-password-file /tmp/pass"))

        def tools(cmd):
            return kubectl("-n tools " + cmd)

        def pod_ip(app):
            return tools(f"get pod -l app={app} -o jsonpath='{{.items[0].status.podIP}}'").strip()

        def lb(svc):
            q = f"get svc {svc} -o jsonpath='{{.status.loadBalancer.ingress[0].ip}}'"
            addr = tools(q).strip()
            if not addr:
                # The ServiceLB of k3s empties the status when the pods change; the operator writes it again.
                show(f"the Service {svc} without an address", tools(f"get svc {svc} -o jsonpath='{{.status}}'"))
                k3s.wait_until_succeeds(KUBE + "k3s kubectl -n tools " + q + " | grep -q 10.87.", timeout=300)
                addr = tools(q).strip()
            return addr

        def logs(app, container=""):
            c = f" -c {container}" if container else ""
            return tools(f"logs deploy/{app}{c} --tail=-1")

        def metric(ip, result):
            out = k3s.succeed(f"curl -sf --max-time 5 http://{ip}:8444/metrics")
            m = re.search(r'magrathea_serviceid_connections_total\{result="' + re.escape(result) + r'"\} (\d+)', out)
            return int(m.group(1)) if m else 0

        def tcp_payloads(pcap):
            # The TCP payloads of a pcap file (Ethernet, Linux cooked v1 and v2), by flow and sequence number.
            import struct
            endian = "<" if pcap[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            link = struct.unpack(endian + "I", pcap[20:24])[0]
            off, flows = 24, {}
            while off + 16 <= len(pcap):
                incl = struct.unpack(endian + "I", pcap[off + 8:off + 12])[0]
                pkt = pcap[off + 16:off + 16 + incl]
                off += 16 + incl
                l2, etype = {1: (14, pkt[12:14]), 113: (16, pkt[14:16]), 276: (20, pkt[0:2])}[link]
                if etype != b"\x08\x00":
                    continue
                ip = pkt[l2:]
                if ip[9] != 6:
                    continue
                tcp = ip[(ip[0] & 15) * 4:struct.unpack("!H", ip[2:4])[0]]
                data = tcp[(tcp[12] >> 4) * 4:]
                if data:
                    flows.setdefault((ip[12:16], tcp[0:4], ip[16:20]), {})[struct.unpack("!I", tcp[4:8])[0]] = data
            return flows

        def captured_header(pcap):
            import struct
            for segs in tcp_payloads(pcap).values():
                stream = b"".join(segs[k] for k in sorted(segs))
                if stream.startswith(b"\r\n\r\n\x00\r\nQUIT\n"):
                    return stream[:16 + struct.unpack("!H", stream[14:16])[0]]
            raise AssertionError("no PROXY header in the capture")

        with subtest("identity: the groups and the policy; the Services with the annotation; the Deployment of the page"):
            alice("admin -yes group create devs")
            alice("admin -yes group create ops")
            alice("admin -yes group members devs alice")
            alice("admin -yes group members ops alice")
            owner.succeed(as_user("alice", "printf 'allow from user:alice to group:k8s-prod tcp/80\\n"
                                  "allow from group:devs to group:k8s-prod tcp/443\\n"
                                  "allow from group:ops to group:k8s-prod tcp/443\\n' > policy.mgpolicy"))
            alice("admin -yes policy set policy.mgpolicy")
            alice("admin -yes k8s cluster put -name prod -namespace apps -namespace tools")
            kubectl("create namespace tools")
            # The order of the page: the annotation (in the Service), the sidecar, then the field identity.
            # S-520: the pin and the field service are literal in the pod template (the page has <fingerprint>).
            k3s.succeed(f"sed 's/<fingerprint>/{network}/' /etc/gitlab.yaml > /tmp/gitlab.yaml")
            kubectl("apply -f /tmp/gitlab.yaml")
            spec = json.loads(tools("get deployment gitlab -o json"))["spec"]["template"]["spec"]
            args = spec["initContainers"][0]["args"]
            assert f"-network={network}" in args and "-service=gitlab.tools.prod" in args, args
            pyid = [
                {"apiVersion": "v1", "kind": "Service",
                 "metadata": {"name": "pyid", "namespace": "tools",
                              "annotations": {"magrathea.io/proxy-protocol": "v2"}},
                 "spec": {"type": "LoadBalancer", "loadBalancerClass": "magrathea.io/lb",
                          "allocateLoadBalancerNodePorts": False, "selector": {"app": "pyid"},
                          "ports": [{"port": 443, "targetPort": 8080}]}},
                {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "pyid", "namespace": "tools"},
                 "spec": {"selector": {"matchLabels": {"app": "pyid"}}, "template": {
                     "metadata": {"labels": {"app": "pyid"}},
                     "spec": {"automountServiceAccountToken": False,
                              "volumes": [{"name": "magrathea-identity", "configMap": {
                                  "name": "magrathea-identity", "items": [{"key": "chain", "path": "chain"}]}}],
                              "containers": [{
                                  "name": "pyid", "image": "idbackend:test",
                                  "command": ["python3", "-u", "/app/serviceid_server.py", "--network",
                                              network, "--service", "pyid.tools.prod",
                                              "--chain", "/etc/magrathea-identity/chain", "--port", "8080"],
                                  "securityContext": {"runAsUser": 10003, "runAsNonRoot": True,
                                                      "allowPrivilegeEscalation": False,
                                                      "readOnlyRootFilesystem": True,
                                                      "capabilities": {"drop": ["ALL"]}},
                                  "volumeMounts": [{"name": "magrathea-identity",
                                                    "mountPath": "/etc/magrathea-identity", "readOnly": True}]}]}}}},
                # The pod of an attacker in the cluster: it sends headers to the backends.
                {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "attacker", "namespace": "tools"},
                 "spec": {"containers": [{"name": "attacker", "image": "idbackend:test",
                                          "command": ["sleep", "3600"]}]}},
            ]
            k3s.succeed(f"echo {shlex.quote(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': pyid}))} "
                        "> /tmp/pyid.json")
            kubectl("apply -f /tmp/pyid.json")
            for svc in ("gitlab", "pyid"):
                k3s.wait_until_succeeds(KUBE + f"k3s kubectl -n tools get svc {svc} -o "
                                        "jsonpath='{.status.loadBalancer.ingress[0].ip}' | grep -q 10.87.", timeout=600)
            # Without the field identity, the operator writes no ConfigMap: the pods wait for it.
            out = tools("get pods -o wide")
            show("the pods before the field identity", out)
            assert "magrathea-identity" not in tools("get configmaps -o name"), tools("get configmaps")
            out = alice("admin k8s service show prod tools/gitlab")
            show("service show (before)", out)
            assert "Identity:         off" in out, out

        with subtest("identity: the field identity of the namespace entry; the state; the ConfigMap; the pods start"):
            out = alice("admin -yes k8s cluster put -name prod -namespace apps -namespace 'tools:::identity=gitlab,pyid'")
            show("cluster put", out)
            owner.wait_until_succeeds(as_user("alice", "magrathea admin k8s service show prod tools/gitlab")
                                      + " | grep -q 'Identity: *on (active; mode certificate)'", timeout=300)
            owner.wait_until_succeeds(as_user("alice", "magrathea admin k8s service show prod tools/pyid")
                                      + " | grep -q 'Identity: *on (active; mode certificate)'", timeout=300)
            out = alice("admin k8s service show prod tools/gitlab")
            show("service show (on)", out)
            assert reductions_of(server, "owner-pc") == 0
            assert "Sidecar of the backend (the field service gitlab.tools.prod" in out, out
            # The operator sees the change of the cluster object at its next comparison (at most 5 minutes).
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n tools get svc gitlab -o "
                                    "jsonpath='{.status.conditions[?(@.type==\"Identity\")].reason}' | grep -qx Active",
                                    timeout=600)
            cm = json.loads(tools("get configmap magrathea-identity -o json"))
            show("the ConfigMap magrathea-identity", json.dumps(
                {k: (v if len(v) < 200 else v[:60] + "...") for k, v in cm["data"].items()}, indent=1))
            assert set(cm["data"]) == {"chain"}, cm["data"].keys()  # S-520: only the chain
            chain_before = cm["data"]["chain"]
            for app in ("gitlab", "pyid"):
                k3s.wait_until_succeeds(KUBE + f"k3s kubectl -n tools rollout status deployment/{app} --timeout=10s",
                                        timeout=300)
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n tools wait --for=condition=Ready pod/attacker --timeout=10s",
                                    timeout=300)
            show("the pods", tools("get pods -o wide"))
            show("the backend behind the sidecar", logs("gitlab", "gitlab"))
            gitlab_addr, pyid_addr = lb("gitlab"), lb("pyid")
            gitlab_pod, pyid_pod = pod_ip("gitlab"), pod_ip("pyid")
            m = re.search(r"inet (10\.87\.\S+)/", owner.succeed("ip -4 -o addr show dev mg0"))
            assert m is not None
            owner_ip = m.group(1)

        with subtest("identity: the backend behind the sidecar gets the caller and its overlay address"):
            # The statement of the enrollment (the guarded signer) verifies at the sidecar.
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{gitlab_addr}:443/ > /tmp/gitlab.out", timeout=300)
            # The groups need the new certificate of the owner (the groups devs and ops).
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{gitlab_addr}:443/ | "
                                      "grep -q 'groups.:..devs.,.ops..'", timeout=300)
            out = owner.succeed(f"curl -sf --max-time 5 http://{gitlab_addr}:443/")
            show("the answer of the backend behind the sidecar", out)
            for want in ('"device":"owner-pc"', '"login":"alice"', '"groups":["devs","ops"]', '"kind":"device"',
                         f'"network":"{network}"', '"service":"gitlab.tools.prod"', '"v":1', f"src {owner_ip}:"):
                assert want in out, (want, out)
            show("the sidecar", logs("gitlab", "magrathea-serviceid"))
            assert metric(gitlab_pod, "accepted") >= 1
            # The guarded signer issued the statement (the line serviceid-key of its issue log).
            out = server.succeed("grep '\"kind\":\"serviceid-key\"' /var/lib/magrathea-signer/issued.log")
            show("the statements in the issue log", out)
            assert '"service":"gitlab.tools.prod"' in out and '"service":"pyid.tools.prod"' in out, out

        with subtest("identity: the backend with the library (the Python example, the mode TCP)"):
            owner.wait_until_succeeds(f"curl -s --http0.9 --max-time 5 http://{pyid_addr}:443/ | "
                                      "grep -q 'hello alice on owner-pc'", timeout=300)
            out = logs("pyid")
            show("the Python example", out)
            assert re.search(r"caller: .*'login': 'alice'.*'groups': \['devs', 'ops'\]", out), out

        with subtest("identity: a header used again, from the node and from a pod, is refused (src-mismatch)"):
            before = logs("gitlab", "gitlab").count("identity ")
            k3s.succeed("(timeout 90 tcpdump -i any -U -s 0 -w /tmp/cap.pcap 'tcp dst port 8443' "
                        "> /tmp/tcpdump.log 2>&1 &)")
            k3s.wait_until_succeeds("grep -q 'listening on' /tmp/tcpdump.log", timeout=30)
            owner.succeed(f"curl -sf --max-time 5 http://{gitlab_addr}:443/")
            k3s.succeed("sleep 1; pkill tcpdump; sleep 1")
            import base64
            hdr = captured_header(base64.b64decode(k3s.succeed("base64 -w0 /tmp/cap.pcap")))
            show("the captured header", f"{len(hdr)} bytes")
            assert b"\xe1" in hdr and b'"v":1' in hdr, hdr[:200]
            b64 = base64.b64encode(hdr).decode()
            send = f"/app/send-header.py {gitlab_pod} 8443 {b64}"
            out = k3s.succeed("python3 /etc/send-header.py " + send.split(" ", 1)[1])
            show("the header again from the node", out)
            assert "answer 0 bytes" in out, out
            out = tools("exec attacker -- python3 " + send)
            show("the header again from a pod", out)
            assert "answer 0 bytes" in out, out
            assert logs("gitlab", "gitlab").count("identity ") == before + 1, logs("gitlab", "gitlab")
            out = logs("gitlab", "magrathea-serviceid")
            show("the sidecar", out)
            assert out.count("reason=src-mismatch") == 2, out
            assert metric(gitlab_pod, "src-mismatch") == 2

        with subtest("identity: the probe from a pod; each false header is refused by both backends"):
            image = "${k8sImage.imageName}:${k8sImage.imageTag}"
            for name, target, service in (("gitlab", f"{gitlab_pod}:8443", "gitlab.tools.prod"),
                                          ("pyid", f"{pyid_pod}:8080", "pyid.tools.prod")):
                # Not `run -i --rm`: its attach waits on stdin after the end of the pod (the test hung 15 minutes).
                tools(f"run probe-{name} --restart=Never --image={image} --command -- /bin/magrathea-serviceid "
                      f"probe -network {network} -service {service} {target}")
                k3s.wait_until_succeeds(KUBE + f"k3s kubectl -n tools get pod probe-{name} "
                                        "-o jsonpath='{.status.phase}' | grep -qxE 'Succeeded|Failed'", timeout=120)
                out = tools(f"logs probe-{name}")
                phase = tools(f"get pod probe-{name} -o jsonpath='{{.status.phase}}'")
                tools(f"delete pod probe-{name} --wait=false")
                show(f"the probe of {name} ({phase})", out)
                assert phase == "Succeeded", (phase, out)
                assert "The backend refused each false header." in out, out
                assert out.count("refused (correct)") == 4 and "ACCEPTED" not in out, out
            # The probe has no key of the network: the sidecar checks the chain before the signature and the time, so
            # three cases end as bad-chain.
            assert metric(gitlab_pod, "no-signature") == 1
            assert metric(gitlab_pod, "bad-chain") == 3
            out = logs("pyid")
            show("the Python example after the probe", out)
            assert "magrathea-probe" not in out, out

        with subtest("identity: a group change closes the open connection"):
            owner.succeed(f"(curl -sN --max-time 600 http://{gitlab_addr}:443/hold > /tmp/hold.out 2>&1; "
                          "echo $? > /tmp/hold.rc) >/dev/null 2>&1 &")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n tools logs deploy/gitlab -c gitlab | "
                                    "grep -q '^hold .*alice'", timeout=60)
            login(step_up=True)  # the removal of a member is high
            alice("admin -yes group members ops")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n tools logs deploy/gitlab -c gitlab | "
                                    "grep -q '^closed .*alice'", timeout=300)
            owner.wait_for_file("/tmp/hold.rc")
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{gitlab_addr}:443/ | "
                                      "grep -q 'groups.:..devs..,'", timeout=300)
            show("the backend after the group change", logs("gitlab", "gitlab"))

        with subtest("identity: a rotation of the node keys; the proxy renews early; the sidecar takes the new chain"):
            login(step_up=True)
            import time
            rotated = time.monotonic()
            show("rotate-keys", alice("admin -yes node rotate-keys server"))
            server.wait_until_succeeds("journalctl -u magrathea-server --no-pager | grep -q 'starts again with its new keys'",
                                       timeout=300)
            login()  # the sessions of the old key end
            # The operator writes the new chain; the sidecar reads it (each 10 seconds).
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n tools get configmap magrathea-identity "
                                    "-o jsonpath='{.data.chain}' > /tmp/chain && "
                                    f"[ \"$(cat /tmp/chain)\" != {shlex.quote(chain_before)} ]", timeout=900)
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n tools logs deploy/gitlab -c magrathea-serviceid | "
                                    "grep -q 'the chain changed'", timeout=120)
            # Only a statement of the new node key verifies now: the proxy follows the manifests and renews early.
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{gitlab_addr}:443/ | grep -q 'login.:.alice'",
                                      timeout=1200)
            # S-521: the proxy follows the manifest and renews at once, the operator writes the chain within 2 minutes,
            # the sidecar reads it after bad-chain. The page says at most about 4 minutes after the new keys.
            took = time.monotonic() - rotated
            show("the time from rotate-keys to the identity at the backend", f"{took:.0f} s")
            assert took < 300, took
            show("the sidecar after the rotation", logs("gitlab", "magrathea-serviceid"))
            _, out = k3s.execute(KUBE + "k3s kubectl -n magrathea-system logs -l app.kubernetes.io/name=magrathea-proxy "
                                 "--tail=-1 --prefix | grep -i -E 'manifest|statement|renew'")
            show("the proxies after the rotation", out)

        with subtest("identity: the NetworkPolicy of the page: only the proxies reach the sidecar (S-524)"):
            kubectl("apply -f /etc/gitlab-policy.yaml")
            dial = shlex.quote(f"import socket; socket.create_connection(('{gitlab_pod}', 8443), 3)")

            deadline = time.monotonic() + 120
            while k3s.execute(KUBE + "k3s kubectl -n tools exec attacker -- python3 -c " + dial)[0] == 0:
                assert time.monotonic() < deadline, "the attacker pod reaches the sidecar with the NetworkPolicy"
                time.sleep(5)
            # The proxy still reaches the sidecar, and the probes of the kubelet keep the pod ready.
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{gitlab_addr}:443/ | grep -q 'login.:.alice'",
                                      timeout=120)
            k3s.succeed(KUBE + "k3s kubectl -n tools rollout status deployment/gitlab --timeout=10s")
            k3s.succeed("sleep 30")  # more than three probe periods of the kubelet
            out = tools("get pods -l app=gitlab -o jsonpath='{.items[0].status.containerStatuses[*].ready}'")
            show("ready with the NetworkPolicy", out)
            assert "false" not in out, out

        with subtest("identity: a proxy with its keys in a Secret starts without the server process: unknown (plan 77)"):
            login(step_up=True)
            alice("admin -yes k8s cluster put -name prod -proxy-keys secret")
            # The operator gets the right for the Secrets of the proxies with the chart.
            k3s.succeed(KUBE + "helm upgrade magrathea-k8s ${chart} -n magrathea-system -f /tmp/values.yaml "
                        "-f /tmp/image.json --set proxyKeys=secret")
            sets = KUBE + "k3s kubectl -n magrathea-system get statefulsets -l app.kubernetes.io/name=magrathea-proxy "
            k3s.wait_until_succeeds(sets + "-o jsonpath='{.items[*].spec.template.spec.automountServiceAccountToken}' "
                                    "| grep -qx 'true true'", timeout=600)
            for name in k3s.succeed(sets + "-o name").split():
                k3s.wait_until_succeeds(KUBE + f"k3s kubectl -n magrathea-system rollout status {name} --timeout=10s",
                                        timeout=300)
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{gitlab_addr}:443/ | grep -q 'login.:.alice'",
                                      timeout=300)
            # Only the process that gives the configurations stops; the Nebula of the node (the relay) goes on.
            # The path unit first: it starts the stopped service again.
            server.succeed("systemctl stop magrathea-server.path magrathea-server.service")
            server.fail("systemctl is-active magrathea-server.service")
            server.succeed("systemctl is-active magrathea-server-nebula.service")
            kubectl("-n magrathea-system delete pod -l app.kubernetes.io/name=magrathea-proxy --wait=true")
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{gitlab_addr}:443/ > /tmp/unknown.out", timeout=300)
            out = owner.succeed("cat /tmp/unknown.out")
            show("the identity without a server process", out)
            show("the proxies without a server process", kubectl("-n magrathea-system get pods -o wide"))
            assert '"kind":"unknown"' in out and "alice" not in out, out
            server.succeed("systemctl start magrathea-server.path magrathea-server.service")
            server.wait_for_open_port(4242)
            owner.wait_until_succeeds(f"curl -sf --max-time 5 http://{gitlab_addr}:443/ | grep -q 'login.:.alice'",
                                      timeout=300)

        with subtest("identity: off for the namespace; the operator removes the ConfigMap (S-523, the right delete)"):
            login(step_up=True)
            alice("admin -yes k8s cluster put -name prod -namespace apps -namespace tools")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n tools get configmaps -o name > /tmp/cms && "
                                    "! grep -q magrathea-identity /tmp/cms", timeout=600)
            _, out = k3s.execute(KUBE + "k3s kubectl -n magrathea-system logs deploy/magrathea-k8s --tail=-1")
            assert not re.search(r"magrathea-identity.*forbidden", out), out
    except Exception:
        diagnose()
        raise
  '';
}
