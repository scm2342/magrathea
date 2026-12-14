# Release 0.31 (plan 38 §2.4 and §2.6, ADR-0064): the Helm chart of the edge on k3s, with two replicas behind the
# Ingress (Traefik of k3s) and a TLS secret of a test CA. A server node attaches the network to the edge; the owner
# turns on SCIM; SCIM requests through the Ingress reach both replicas while the node polls through the Ingress: the
# replicas share the requests. Then one replica stops (a pod is deleted), and the requests still work.
{
  magratheaModule,
  magrathea,
  edgeImage,
  chart,
}:
let
  # The TLS certificate of corp.test, from a test CA (the Ingress serves it; the clients trust the CA).
  corpTLS =
    pkgs:
    pkgs.runCommand "corp-tls" { nativeBuildInputs = [ pkgs.openssl ]; } ''
      mkdir $out
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=test-ca \
        -keyout ca.key -out $out/ca.pem
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=corp.test -keyout $out/key.pem -out req.csr
      printf 'subjectAltName=DNS:corp.test\n' > ext
      openssl x509 -req -in req.csr -CA $out/ca.pem -CAkey ca.key -CAcreateserial -days 3650 -extfile ext -out $out/cert.pem
    '';
  corpHost =
    { nodes, ... }:
    {
      networking.hosts.${nodes.k3s.networking.primaryIPAddress} = [ "corp.test" ];
    };
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "edge-k3s";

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
          ];
          images = [
            pkgs.k3s.airgap-images
            edgeImage
          ];
        };
        environment.systemPackages = [ pkgs.kubernetes-helm ];
        environment.etc."corp-tls".source = corpTLS pkgs;
      };
    server = {
      imports = [
        common
        corpHost
      ];
      services.magrathea.server.enable = true;
    };
    # The owner with `magrathea up` (no installation; as in the VM test edge).
    owner =
      { pkgs, ... }:
      {
        imports = [ corpHost ];
        networking.firewall.trustedInterfaces = [ "mg0" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          magrathea
          pkgs.oath-toolkit
          pkgs.openssl
        ];
        environment.etc."corp-tls".source = corpTLS pkgs;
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

    def kubectl(cmd):
        return k3s.succeed(KUBE + "k3s kubectl " + cmd)

    def diagnose():
        _, out = k3s.execute(KUBE + "k3s kubectl get pods -A -o wide; " + KUBE +
                             "k3s kubectl describe pods -l app.kubernetes.io/name=magrathea-edge")
        show("pods", out)
        _, out = k3s.execute(KUBE + "k3s kubectl logs -l app.kubernetes.io/name=magrathea-edge --tail=40 --prefix")
        show("edge logs", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | grep -i edge | tail -n 30")
        show("server edge", out)

    start_all()
    for m in (k3s, server, owner):
        m.wait_for_unit("multi-user.target")
    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("k3s with Traefik; the server node and the owner"):
            k3s.wait_for_unit("k3s.service")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl get nodes | grep -q ' Ready'", timeout=300)
            k3s.wait_until_succeeds(KUBE + "k3s kubectl -n kube-system rollout status deployment/traefik --timeout=10s",
                                    timeout=600)
            out = server.succeed(f"magrathea-server-init -network home -owner alice -endpoint {server_ip} "
                                 "-cidr4 10.87.0.0/16 -no-offline-root")
            found = re.search(r"Network fingerprint: ([0-9a-f]{64})", out)
            assert found is not None, out
            fingerprint = found.group(1)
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

        with subtest("the chart with two replicas behind the Ingress"):
            kubectl("create secret tls corp-tls --cert=/etc/corp-tls/cert.pem --key=/etc/corp-tls/key.pem")
            values = {
                "image": {"repository": "${edgeImage.imageName}", "tag": "${edgeImage.imageTag}", "pullPolicy": "Never",
                          "unpinned": True},
                "replicaCount": 2,
                "config": {
                    "hosts": [{"name": "corp.test"}],
                    "networks": [{"host": "corp.test", "network": "home", "fingerprint": fingerprint, "listed": True}],
                    "proxy": {"trusted": ["10.42.0.0/16"]},
                },
                "ingress": {"enabled": True, "className": "traefik", "annotations": {},
                            "tls": [{"secretName": "corp-tls", "hosts": ["corp.test"]}]},
            }
            k3s.succeed(f"echo {shlex.quote(json.dumps(values))} > /tmp/values.json")
            k3s.succeed(KUBE + "helm install edge ${chart} -f /tmp/values.json")
            k3s.wait_until_succeeds(KUBE + "k3s kubectl rollout status deployment/edge --timeout=10s", timeout=600)
            show("pods", kubectl("get pods -o wide"))
            assert len(kubectl("get pods -l app.kubernetes.io/name=magrathea-edge -o name").split()) == 2
            show("peers", kubectl("get endpoints edge-peers -o wide"))
            owner.wait_until_succeeds("curl -sf --cacert /etc/corp-tls/ca.pem -o /dev/null https://corp.test/j", timeout=120)

        with subtest("the attachment; the bundle reaches both replicas"):
            owner.succeed(as_user("alice", "magrathea admin -yes access on"))
            spki = owner.succeed("openssl s_client -connect corp.test:443 -servername corp.test < /dev/null 2>/dev/null | "
                                 "openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | sha256sum").split()[0]
            owner.succeed(as_user("alice", f"magrathea admin -yes edge attach -spki {spki} https://corp.test/n/home"))
            # Each pod has the network in its discovery (the bundle from the node, or from its peer).
            k3s.wait_until_succeeds(
                "for p in $(" + KUBE + "k3s kubectl get pods -l app.kubernetes.io/name=magrathea-edge "
                "-o jsonpath='{.items[*].status.podIP}'); do "
                "curl -sf -H 'Host: corp.test' http://$p:8080/.well-known/magrathea | grep -q home || exit 1; done",
                timeout=180)

        with subtest("SCIM through the Ingress: the requests reach both replicas, the node polls one"):
            owner.succeed(as_user("alice", "magrathea admin -yes idp put -name corp -issuer https://idp.corp.test "
                                           "-key-claim oid -browser-client mg"))
            out = owner.succeed(as_user("alice", "magrathea admin -yes idp scim-token corp"))
            found = re.search(r"(mgscim_[A-Za-z0-9_-]+)", out)
            assert found is not None, out
            owner.succeed(f"echo 'Authorization: Bearer {found.group(1)}' > /tmp/scim.h")
            base = "https://corp.test/n/home/scim/v2"
            scim = "curl -s --cacert /etc/corp-tls/ca.pem -H @/tmp/scim.h -o /dev/null -w '%{http_code}' "
            # The replicas know the token after the next publish of the bundle (each minute), also by their peers.
            owner.wait_until_succeeds(scim + f"{base}/ServiceProviderConfig | grep -q 200", timeout=180)
            codes = [owner.succeed(scim + f"{base}/ServiceProviderConfig").strip() for _ in range(12)]
            show("SCIM codes", " ".join(codes))
            assert codes == ["200"] * 12, codes

        with subtest("one replica stops: the requests still work"):
            pod = kubectl("get pods -l app.kubernetes.io/name=magrathea-edge -o jsonpath='{.items[0].metadata.name}'").strip()
            kubectl(f"delete pod {pod} --wait=false")
            owner.wait_until_succeeds(scim + f"{base}/ServiceProviderConfig | grep -q 200", timeout=180)
            k3s.wait_until_succeeds(KUBE + "k3s kubectl rollout status deployment/edge --timeout=10s", timeout=300)
            # The Ingress takes the new pod and drops the deleted one some seconds after the rollout (a 503 in this
            # time made the test fail under load, 2026-12-05): wait until the old pod is gone and six requests pass.
            k3s.wait_until_succeeds(KUBE + f"k3s kubectl wait --for=delete pod/{pod} --timeout=10s", timeout=180)
            six = " && ".join([scim + f"{base}/ServiceProviderConfig | grep -q 200"] * 6)
            owner.wait_until_succeeds(six, timeout=120)
            codes = [owner.succeed(scim + f"{base}/ServiceProviderConfig").strip() for _ in range(12)]
            show("SCIM codes after the restart of a replica", " ".join(codes))
            assert codes == ["200"] * 12, codes
    except Exception:
        diagnose()
        raise
  '';
}
