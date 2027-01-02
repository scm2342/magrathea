# The upgrade of a v0.60.0 network to the current release (plans/14, plan 23). The hosts start with the binary and
# the NixOS module of the tag v0.60.0 (the flake input magrathea-v0_60_0) and switch to the current ones (a
# specialisation that replaces the module and the package, as `nixos-rebuild switch`). The order of plan 23: the
# server node first, then the devices. Between the steps, old agents and the old CLI operate with the new server
# node, and the new agent operates with the state of v0.60.0: the data formats (internal/store, proto/, the
# FSM) and the feature ratchet.
# Plan 66 step (h): a Kubernetes cluster (k3s) with the chart and the image of v0.60.0 and two published Services. The
# old proxies operate with the new server node and renew after the gate k8s/identity; the proxies of v0.60.0 have
# the capability, so the identity of the caller is active with them and the old proxy writes the signed header. After
# the update of the chart and the image, the new proxy keeps the identity active and writes the signed header too.
# Plan 71 §8: a service of the device web with a backend on a unix socket (with the identity of the caller), one on TCP
# and one on TCP with the signed identity (from v0.60.0). All continue after the switch of the server node and of the
# device; then the plain TCP port gets the signed identity too.
# Plan 77 §4.5: the network of v0.60.0 is in the warm-up of the mode certificate, so each identity of the caller has the
# mode table. The end of the warm-up does not move with the upgrade. The mode certificate itself is not in this test:
# the VM tests device-services, k8s-services and signed-identity have it.
{
  magratheaModule,
  magrathea,
  oldModule,
  oldMagrathea,
  k8sImage,
  oldK8sImage,
  chart,
  oldChart,
}:
let
  common =
    { lib, ... }:
    {
    imports = [ oldModule ];
    services.magrathea.package = oldMagrathea;
    specialisation.current.configuration = {
      disabledModules = [ oldModule ];
      imports = [ magratheaModule ];
      services.magrathea.package = lib.mkForce magrathea;
    };
  };
  # The backends of the Services: busybox httpd (web) and socat, which keeps the first bytes of each connection (id).
  backendImage =
    pkgs:
    pkgs.dockerTools.buildImage {
      name = "backend";
      tag = "test";
      copyToRoot = pkgs.buildEnv {
        name = "backend-root";
        paths = [
          pkgs.busybox
          pkgs.socat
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
  name = "upgrade-v0.60.0";

  nodes = {
    n1 =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.server.enable = true;
        environment.systemPackages = [ pkgs.nebula ]; # nebula-cert print: the CA of the node
      };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [ pkgs.oath-toolkit ];
      };
    web =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        environment.systemPackages = [ pkgs.python3 ];
        environment.etc."identity-backend.py".source = ./identity-backend.py; # plan 71 §8: the backends of the service
      };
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
            oldK8sImage
            k8sImage
            (backendImage pkgs)
          ];
        };
        environment.systemPackages = [ pkgs.kubernetes-helm ];
      };
  };

  testScript = ''
    import base64
    import json
    import re
    import shlex
    import time

    start_all()
    for m in (n1, laptop, web, k3s):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for m in (n1, laptop, web):
            for unit in ("magrathea-agent", "magrathea-nebula", "magrathea-server", "magrathea-signer", "magrathea-services",
                         "magrathea-server-nebula", "magrathea-server-key"):
                _, out = m.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
                show(f"{m.name} {unit}", out)
        _, out = k3s.execute(KUBE + "k3s kubectl get pods,svc,statefulsets,configmaps -A -o wide; " + KUBE +
                             "k3s kubectl -n magrathea-system logs -l app.kubernetes.io/name=magrathea-k8s --tail=60; " +
                             KUBE + "k3s kubectl -n magrathea-system logs -l app.kubernetes.io/name=magrathea-proxy "
                             "--tail=60 --prefix; " + KUBE + "k3s kubectl -n apps get svc -o yaml")
        show("k3s", out)

    KUBE = "KUBECONFIG=/etc/rancher/k3s/k3s.yaml "

    def kubectl(cmd):
        return k3s.succeed(KUBE + "k3s kubectl " + cmd)

    def alice(cmd):
        return laptop.succeed(as_alice("magrathea " + cmd))

    def apply(obj):
        k3s.succeed(f"echo {shlex.quote(json.dumps(obj))} > /tmp/obj.json")
        return kubectl("apply -f /tmp/obj.json")

    def issued(name):
        # The number of the certificates of a proxy in the issue log of the signer of n1.
        return int(n1.succeed(f"grep -c '\"name\":\"{name}' /var/lib/magrathea-signer/issued.log || true").strip())

    def first_bytes(addr):
        # The first bytes that the backend of the Service id got from the proxy (the PROXY header), as hex.
        k3s.succeed(KUBE + "k3s kubectl -n apps exec deploy/id -- rm -f /tmp/in")
        for _ in range(60):
            laptop.execute(f"curl -s --max-time 2 -d hello http://{addr}/")
            rc, out = k3s.execute(KUBE + "k3s kubectl -n apps exec deploy/id -- od -An -tx1 -v /tmp/in")
            out = "".join(out.split())
            if rc == 0 and out.startswith("0d0a0d0a000d0a515549540a"):
                return out
            laptop.sleep(2)
        raise AssertionError("no PROXY header at the backend")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    def copy(src, path, dst, dpath):
        data = src.succeed(f"base64 -w0 {path}").strip()
        dst.succeed(f"echo -n {data} | base64 -d > {dpath} && chmod 0644 {dpath}")

    def ip_of(m):
        found = re.search(r"inet (\S+)/", m.succeed("ip -4 -o addr show dev eth1"))
        assert found is not None
        return found.group(1)

    def version(m):
        return m.succeed("magrathea version").strip()

    def switch(m, units):
        # As `nixos-rebuild switch` to the current release. Question 436: without a restart by hand, each service runs
        # the binary of the new package afterwards (the switch restarts it; a path unit must not start the old unit).
        out = m.succeed("/run/current-system/specialisation/current/bin/switch-to-configuration test 2>&1")
        show(f"{m.name} switch", out)
        for u in units:
            m.wait_until_succeeds(f"systemctl is-active {u}", timeout=60)
            exe = m.succeed(f"readlink /proc/$(systemctl show -p MainPID --value {u})/exe").strip()
            show(f"{m.name} {u} runs", exe)
            assert exe.startswith("${magrathea}/"), f"{u} on {m.name} runs {exe}, not the new package (question 436)"
        show(f"{m.name} version", version(m))

    def generation(m):
        return m.succeed("readlink /var/lib/magrathea/current").strip()

    def new_generation(m, before, timeout=240):
        m.wait_until_succeeds(f"test \"$(readlink /var/lib/magrathea/current)\" != {before}", timeout=timeout)

    def service_answers():
        # The service app of web: the unix socket gives the identity, the plain TCP port has no header, the signed one
        # has.
        laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{app_ip}:443/ | grep -q 'login.:.alice'", timeout=240)
        laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{app_ip}:8443/ | grep -q 'tcp plain'", timeout=120)
        laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{app_ip}:8444/ | grep -q 'tcp proxy'", timeout=240)
        show("web services", web.succeed("magrathea services list"))

    def warm_up(out):
        # The end of the warm-up in the text of an identity in the mode table.
        found = re.search(r"on \(active; mode table: waits for the warm-up until (\d{4}-[^)]+)\)", out)
        assert found is not None, out
        return found.group(1)

    APP_RULE = "allow from user:alice to group:share-app tcp/443,8443,8444\\n"

    n1_ip = ip_of(n1)
    used_codes = []
    secret = "/home/alice/totp.secret"

    def login(step_up=False):
        code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        while code in used_codes:
            laptop.sleep(5)
            code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
        used_codes.append(code)
        flag = "-step-up " if step_up else ""
        laptop.succeed(f"echo {code} | " + as_alice(f"magrathea login {flag}-password-file /tmp/pass"))

    try:
        with subtest("v0.60.0: a network with the owner's laptop and web"):
            show("n1 version (old)", version(n1))
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            copy(n1, "/var/lib/magrathea-server/owner.mgjoin", laptop, "/tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed("echo 'correct horse battery staple' > /tmp/pass && chmod 0644 /tmp/pass")
            laptop.succeed(
                "mkfifo /tmp/code && chmod 0666 /tmp/code && "
                "(" + as_alice("magrathea credential -password-file /tmp/pass -totp-secret-out " + secret + " setup")
                + " 0<>/tmp/code > /tmp/setup.out 2>&1; echo $? > /tmp/setup.rc) & "
                "for i in $(seq 600); do test -s " + secret + " && break; sleep 0.1; done; "
                "oathtool --totp -b $(cat " + secret + ") > /tmp/code; "
                "for i in $(seq 600); do test -s /tmp/setup.rc && break; sleep 0.1; done"
            )
            assert laptop.succeed("cat /tmp/setup.rc").strip() == "0", laptop.succeed("cat /tmp/setup.out")
            used_codes.append(laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip())
            login()
            # A short outage budget: web renews often, also between the steps of the upgrade.
            laptop.succeed(as_alice("magrathea admin -yes profile put -name short -outage-budget 3m"))
            laptop.succeed(as_alice("magrathea admin -yes token create -profile short -mode auto -out /tmp/web.mgjoin"))
            copy(laptop, "/tmp/web.mgjoin", web, "/tmp/web.mgjoin")
            web.succeed("magrathea-join -yes -name web /tmp/web.mgjoin")
            web.wait_for_file("/var/lib/magrathea/current/operational.crt")
            listing = laptop.succeed(as_alice("magrathea admin -yes device list"))
            show("device list (old)", listing)
            web_ip = next(l for l in listing.splitlines() if l.startswith("web ")).split()[2]
            laptop.succeed(as_alice("echo 'allow from user:alice to device:web icmp' > policy.mgpolicy"))
            laptop.succeed(as_alice("magrathea admin -yes policy set policy.mgpolicy"))
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)

        with subtest("v0.60.0: a service of web with a backend on a unix socket, a plain and a signed one on TCP"):
            login(step_up=True)
            alice("admin -yes group create share-app")
            laptop.succeed(as_alice("printf 'allow from user:alice to device:web icmp\\n" + APP_RULE + "' > policy.mgpolicy"))
            alice("admin -yes policy set policy.mgpolicy")
            alice("admin -yes service gate profiles")
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes service put -name app -hosts web -port 443,8443,8444 "
                                                "-to share-app -identity"), timeout=120)
            web.succeed("mkdir -m 0755 -p /run/idb && touch /run/idb/log")
            web.succeed("systemd-run --unit idb-good python3 /etc/identity-backend.py good")
            web.wait_for_file("/run/idb/magrathea.sock")
            web.wait_until_succeeds("magrathea services list | grep -q '^app '", timeout=120)
            web.succeed("magrathea services backend app 443=unix:/run/idb/magrathea.sock")
            web.succeed("magrathea services backend app 8443=127.0.0.1:8090")
            web.wait_until_succeeds("magrathea services backend app 8444=signed:127.0.0.1:8090", timeout=120)
            web.wait_until_succeeds("magrathea services list | grep -E '^app .* ready '", timeout=180)
            web.wait_until_succeeds("magrathea services list | grep -qF 'signed:127.0.0.1:8090 (identity: ready)'", timeout=240)
            found = re.search(r"(\d+\.\d+\.\d+\.\d+) on web:", alice("admin -yes service show app"))
            assert found is not None
            app_ip = found.group(1)
            service_answers()
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes service list") +
                                       " | grep -q 'mode table: waits for the warm-up until '", timeout=300)

        with subtest("v0.60.0: a Kubernetes cluster with the chart and the image of v0.60.0, two published Services"):
            k3s.wait_for_unit("k3s.service")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl get nodes | grep -q ' Ready'", timeout=300)
            issuer = json.loads(kubectl("get --raw /.well-known/openid-configuration"))["issuer"]
            jwks = kubectl("get --raw /openid/v1/jwks").strip()
            laptop.succeed(f"echo {shlex.quote(jwks)} > /home/alice/jwks.json && chown alice /home/alice/jwks.json")
            alice("admin -yes group create k8s")
            # A short outage budget: the proxies renew often, also between the steps of the upgrade.
            alice("admin -yes profile put -name k8s -groups k8s -strict-outbound -outage-budget 3m")
            alice(f"admin -yes k8s cluster put -name prod -issuer {issuer} -jwks-file jwks.json -profile k8s -namespace apps")
            laptop.succeed(as_alice("printf 'allow from user:alice to device:web icmp\\n" + APP_RULE +
                                    "allow from user:alice to group:k8s tcp/80\\n' > policy.mgpolicy"))
            alice("admin -yes policy set policy.mgpolicy")
            # The pods are behind the NAT of k3s: a relay carries the tunnels.
            alice("admin -yes node relay n1 on")
            out = alice("admin k8s cluster show prod")
            values = out.split("The values of the Helm chart magrathea-k8s")[1].split("\n", 1)[1]
            kubectl("create namespace magrathea-system")
            kubectl("label namespace magrathea-system pod-security.kubernetes.io/enforce=restricted")
            k3s.succeed(f"cat > /tmp/values.yaml <<'EOF'\n{values}\nEOF")
            for f, repo, tag in (("old", "${oldK8sImage.imageName}", "${oldK8sImage.imageTag}"),
                                 ("new", "${k8sImage.imageName}", "${k8sImage.imageTag}")):
                image = {"image": {"repository": repo, "tag": tag, "pullPolicy": "Never", "unpinned": True}}
                k3s.succeed(f"echo {shlex.quote(json.dumps(image))} > /tmp/{f}-image.json")
            k3s.succeed(KUBE + "helm install magrathea-k8s ${oldChart} -n magrathea-system -f /tmp/values.yaml "
                        "-f /tmp/old-image.json")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n magrathea-system rollout status deployment/magrathea-k8s "
                                    "--timeout=10s", timeout=300)
            kubectl("create namespace apps")
            # The image has no /tmp.
            keep = "mkdir -p /tmp && exec socat -u TCP-LISTEN:8080,reuseaddr,fork CREATE:/tmp/in"
            for name, cmd in (("web", None), ("id", keep)):
                container = {"name": name, "image": "backend:test", "imagePullPolicy": "Never"}
                if cmd:
                    container["command"] = ["sh", "-c", cmd]
                apply({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": "apps"},
                       "spec": {"selector": {"matchLabels": {"app": name}}, "template": {
                           "metadata": {"labels": {"app": name}}, "spec": {"containers": [container]}}}})
                meta = {"name": name, "namespace": "apps"}
                if cmd:
                    meta["annotations"] = {"magrathea.io/proxy-protocol": "v2"}
                apply({"apiVersion": "v1", "kind": "Service", "metadata": meta,
                       "spec": {"type": "LoadBalancer", "loadBalancerClass": "magrathea.io/lb",
                                "allocateLoadBalancerNodePorts": False, "selector": {"app": name},
                                "ports": [{"port": 80, "targetPort": 8080}]}})
            for name in ("web", "id"):
                k3s.wait_until_succeeds(KUBE + f"k3s kubectl -n apps get svc {name} -o "
                                        "jsonpath='{.status.loadBalancer.ingress[0].ip}' | grep -q 10.87.", timeout=600)
            web_svc = kubectl("-n apps get svc web -o jsonpath='{.status.loadBalancer.ingress[0].ip}'").strip()
            id_svc = kubectl("-n apps get svc id -o jsonpath='{.status.loadBalancer.ingress[0].ip}'").strip()
            laptop.wait_until_succeeds(f"curl -sf --max-time 5 http://{web_svc}/ | grep -q 'hello from the cluster'",
                                       timeout=300)
            # The old proxy writes the header with only the addresses (the length 12).
            out = first_bytes(id_svc)
            show("the header of the old proxy", out[:64])
            assert out[24:32] == "2111000c", out[:64]

        with subtest("the server node switches first: old agents and the old CLI operate with it"):
            warm_up_end = warm_up(alice("admin -yes service list"))
            show("the end of the warm-up (old)", warm_up_end)
            switch(n1, ["magrathea-signer", "magrathea-server", "magrathea-server-nebula"])
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            # web (old agent) renews with the new server node.
            new_generation(web, generation(web))
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)
            # The old CLI: a change through the new server node reaches the devices.
            login()
            before = generation(web)
            laptop.succeed(as_alice("magrathea admin -yes group create upgraded"))
            laptop.succeed(as_alice("magrathea admin -yes device groups web upgraded"))
            new_generation(web, before)
            show("web status (old agent, new node)", web.succeed("magrathea status"))
            service_answers()
            out = alice("admin -yes service list")
            show("service list (old CLI, new node)", out)
            assert warm_up(out) == warm_up_end, out  # the upgrade does not start the warm-up again

        with subtest("ADR-0100: the node continues with the encrypted key files of v0.60.0; its Nebula starts with them"):
            D = "/var/lib/magrathea-server"
            n1.wait_until_succeeds(f"test -s {D}/keys/nebula.key.enc && ! test -e {D}/keys/nebula.key", timeout=180)
            show("n1 keys", n1.succeed(f"ls -la {D} {D}/keys"))
            n1.fail(f"ls {D}/keys | grep -E '^(credential|credential-share|nebula)\\.key$|\\.tmp-'")
            n1.succeed(f"test -s {D}/keys/credential.key.enc && test -s {D}/keys/credential-share.key.enc")
            n1.fail(f"grep -rlE 'PRIVATE KEY|CREDENTIAL KEY|CREDENTIAL SHARE KEY' {D}")
            key = n1.succeed(f"grep -E '^ +key:' {D}/nebula/current/nebula.yml").strip()
            assert key == f"key: {D}/keys/nebula.key.enc", key
            # The Nebula of the node starts again with the encrypted key; a handshake of the laptop with the lighthouse.
            n1.succeed("systemctl restart magrathea-server-nebula")
            n1.wait_for_unit("magrathea-server-nebula.service")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=180)
            # In place of a reboot (a reboot of the test VM boots the system of v0.60.0 again: the specialisation is
            # not its boot entry): all units of the node stop, /run goes, and the path units start them again.
            n1.succeed("systemctl stop magrathea-server.path magrathea-server-nebula.path magrathea-signer.path "
                       "magrathea-server-wgbridge.path magrathea-server magrathea-server-nebula magrathea-signer "
                       "magrathea-server-wgbridge magrathea-server-key magrathea-signer-key")
            n1.succeed("rm -rf /run/magrathea-server /run/magrathea-signer")
            n1.succeed("systemctl start magrathea-server-nebula.path magrathea-signer.path magrathea-server.path "
                       "magrathea-server-wgbridge.path")
            n1.wait_for_unit("magrathea-server-nebula.service")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=180)
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=180)

        with subtest("the devices switch: the new agent continues with the state of v0.60.0"):
            switch(web, ["magrathea-nebula", "magrathea-agent"])
            switch(laptop, ["magrathea-nebula", "magrathea-agent"])
            for m in (web, laptop):
                m.wait_for_file("/run/magrathea-agent/agent.sock")
            new_generation(web, generation(web))
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)
            # The session of the old CLI stays valid; a policy change from the new CLI reaches web.
            login()
            before = generation(web)
            laptop.succeed(as_alice(
                "printf 'allow from user:alice to device:web icmp\\nallow from user:alice to group:upgraded tcp/22\\n"
                + APP_RULE + "allow from user:alice to group:k8s tcp/80\\n' > policy.mgpolicy"))
            show("policy set (new)", laptop.succeed(as_alice("magrathea admin -yes policy set policy.mgpolicy")))
            new_generation(web, before)
            out = web.succeed("magrathea status")
            show("web status (new)", out)
            assert "Nebula:      running" in out, out
            show("device list (new)", laptop.succeed(as_alice("magrathea admin -yes device list")))
            state = json.loads(web.succeed("cat /var/lib/magrathea/agent.json"))
            show("web agent state", json.dumps(state, indent=2))

        with subtest("plan 71: the service of v0.60.0 continues, also its signed port; then the plain port gets the identity"):
            exe = web.succeed("readlink /proc/$(systemctl show -p MainPID --value magrathea-services)/exe").strip()
            assert exe.startswith("${magrathea}/"), exe
            service_answers()
            web.succeed("magrathea services list | grep -qF 'signed:127.0.0.1:8090 (identity: ready)'")
            web.succeed("magrathea services backend app 8443=signed:127.0.0.1:8090")
            show("web services identity", web.succeed("magrathea services identity app"))
            # The TCP backend now gets a header (it does not verify it: the VM test signed-identity does).
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{app_ip}:8443/ | grep -q 'tcp proxy'", timeout=120)
            laptop.wait_until_succeeds(f"curl -sf --max-time 3 http://{app_ip}:443/ | grep -q 'login.:.alice'", timeout=120)

        with subtest("the old proxies with the new server node: the identity is active; renewals; the signed header"):
            # The gate k8s/identity: one node, and it has the new release. The proxies of v0.60.0 have the
            # capability of the identity, so the identity is active with them. They know the mode certificate
            # (plan 77), but the network is in the warm-up: the server node sends them the table of the callers.
            out = alice("admin -yes k8s cluster put -name prod -namespace 'apps:::identity=id'")
            show("cluster put identity", out)
            laptop.wait_until_succeeds(as_alice("magrathea admin k8s service show prod apps/id") +
                                       " | grep -q 'Identity: *on (active; mode table: waits for the warm-up until '", timeout=600)
            out = alice("admin k8s service show prod apps/id")
            show("service show (old proxy)", out)
            assert warm_up(out) == warm_up_end, out
            # The old proxies renew with the new server node, and their Services answer.
            for name in ("web", "id"):
                count = issued(f"{name}.apps.prod")
                n1.wait_until_succeeds(f"test $(grep -c '\"name\":\"{name}.apps.prod' "
                                       f"/var/lib/magrathea-signer/issued.log) -gt {count}", timeout=300)
            laptop.wait_until_succeeds(f"curl -sf --max-time 5 http://{web_svc}/ | grep -q 'hello from the cluster'",
                                       timeout=180)
            # The old proxy signs the header: 0xE0 with "v":1 (one format since v0.58.0) and the login, then 0xE1.
            for _ in range(60):
                raw = bytes.fromhex(first_bytes(id_svc))
                if b'"v":1' in raw and b'"login":"alice"' in raw:
                    break
                laptop.sleep(5)
            show("the header of the old proxy", raw[:400].decode("latin-1"))
            assert b'"v":1' in raw and b'"login":"alice"' in raw and b"\xe1" in raw, raw[:400]
            show("the issue log", n1.succeed("tail -n 12 /var/lib/magrathea-signer/issued.log"))

        with subtest("the chart and the image of the new release: the new proxy signs the header"):
            k3s.succeed(KUBE + "helm upgrade magrathea-k8s ${chart} -n magrathea-system -f /tmp/values.yaml "
                        "-f /tmp/new-image.json")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n magrathea-system rollout status deployment/magrathea-k8s "
                                    "--timeout=10s", timeout=300)
            # The operator replaces the pods of the two proxies: the checks below are for the new image, not the old pods.
            k3s.wait_until_succeeds(
                "test \"$(" + KUBE + "k3s kubectl -n magrathea-system get pods -l app.kubernetes.io/name=magrathea-proxy "
                "-o jsonpath='{range .items[*]}{.spec.containers[0].image} {.status.containerStatuses[0].ready}{\"\\n\"}{end}' "
                "| sort | uniq -c | xargs)\" = '2 ${k8sImage.imageName}:${k8sImage.imageTag} true'", timeout=300)
            show("the pods of the new proxies", kubectl("-n magrathea-system get pods -o wide"))
            laptop.wait_until_succeeds(as_alice("magrathea admin k8s service show prod apps/id") +
                                       " | grep -q 'Identity: *on (active; mode table: waits for the warm-up until '", timeout=600)
            out = alice("admin k8s service show prod apps/id")
            show("service show (new proxy)", out)
            assert warm_up(out) == warm_up_end, out
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n apps get svc id -o "
                                    "jsonpath='{.status.conditions[?(@.type==\"Identity\")].reason}' | grep -qx Active",
                                    timeout=600)
            cm = json.loads(kubectl("-n apps get configmap magrathea-identity -o json"))
            assert set(cm["data"]) == {"chain"}, cm["data"].keys()  # S-520: only the chain
            n1.succeed("grep -q '\"kind\":\"serviceid-key\".*\"service\":\"id.apps.prod\"' "
                       "/var/lib/magrathea-signer/issued.log")
            # The signed header: 0xE0 with "v":1 (plan 74 step c: one version) and the login, then 0xE1.
            for _ in range(60):
                raw = bytes.fromhex(first_bytes(id_svc))
                if b'"v":1' in raw and b'"login":"alice"' in raw:
                    break
                laptop.sleep(5)
            show("the header of the new proxy", raw[:400].decode("latin-1"))
            assert b'"v":1' in raw and b'"login":"alice"' in raw and b"\xe1" in raw, raw[:400]
            laptop.wait_until_succeeds(f"curl -sf --max-time 5 http://{web_svc}/ | grep -q 'hello from the cluster'",
                                       timeout=300)

        with subtest("after the upgrade: the credential nodes stay in the manifest (ADR-0058); the entitlements"):
            # The signer pinned the network fingerprint of node.json at its first start.
            pinned = n1.succeed("cat /var/lib/magrathea-signer/network-fingerprint").strip()
            node_fp = n1.succeed("grep -o '\"network_fingerprint\": *\"[0-9a-f]*' "
                                 "/var/lib/magrathea-server/node.json | grep -o '[0-9a-f]*$'").strip()
            assert pinned and pinned == node_fp, (pinned, node_fp)
            # A v0.60.0 network has the credential nodes in the manifest from its start (server/init.go).
            out = laptop.succeed(as_alice("magrathea admin -yes node list"))
            show("node list", out)
            assert "no credential nodes" not in out, out
            login(step_up=True)
            laptop.fail(as_alice("magrathea admin -yes node credential-roles"))  # the manifest has them already
            # web renews with the entitlement that the voter signed.
            before = generation(web)
            new_generation(web, before)
            laptop.wait_until_succeeds(f"ping -c 1 -W 2 {web_ip}", timeout=120)
            # The signer refuses a request of the server process without an entitlement.
            host = n1.succeed("nebula-cert print -json -path /var/lib/magrathea-server/nebula/current/host.crt")
            ca_fp = re.search(r'"issuer":\s*"([0-9a-f]{64})"', host)
            assert ca_fp is not None, host
            body = json.dumps({
                "caFingerprint": base64.b64encode(ca_fp.group(1).encode()).decode(),
                "name": "forged.home.internal", "networks": ["10.87.0.99/16"], "groups": ["mg:member"],
                "publicKey": base64.b64encode(bytes(32)).decode(), "lifetimeMs": "3600000",
                "nowMs": str(int(time.time() * 1000)), "kind": "operational", "subjectId": "dev_forged",
            })
            n1.succeed(f"echo {shlex.quote(body)} > /tmp/forged.json && chmod 0644 /tmp/forged.json")
            out = n1.succeed(
                "runuser -u magrathea -- curl -s -w '\\n%{http_code}' --unix-socket /run/magrathea-signer/signer.sock "
                "-H 'Content-Type: application/json' --data @/tmp/forged.json "
                "http://signer/magrathea.signer.v1.SignerService/Issue")
            show("forged request", out)
            assert out.rstrip().endswith("403") and "permission_denied" in out, out
            out = laptop.succeed(as_alice("magrathea admin -yes node list"))
            show("node list", out)
            # No anomaly of the numbered issue log (S-01a). A content anomaly of the group change above can be there
            # (question 99: a certificate during the change of the groups).
            assert "S-01a" not in out, out
    except Exception:
        diagnose()
        raise
  '';
}
