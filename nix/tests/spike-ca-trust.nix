# Spike ca-trust (plan 60 step a, §5.1, question 510; plans/spikes/ca-trust.md): do the TLS clients of Linux enforce
# the limits of a root CA in the trust store of a user? The program spikes/catrust makes a root with critical name
# constraints (acme.internal, 10.87.0.0/16) and the extended key usage serverAuth, and one leaf for each case. One VM:
# the servers listen on all addresses; /etc/hosts and the addresses on lo send each name to them. The clients:
# OpenSSL (s_client and curl), GnuTLS (gnutls-cli), Firefox (NSS, the root in the profile) and Chromium (the root in
# the NSS database of the user), the browsers through Selenium. A client passes when it accepts "ok" and "ok-ip" and
# refuses each other case. The test prints the table and fails only when a control ("ok", "ok-ip") is refused: the
# result is the table, not a pass.
{ pkgs }:
let
  catrust = pkgs.buildGoModule {
    pname = "spike-catrust";
    version = "0";
    src = ../../spikes/catrust;
    vendorHash = null;
    env.CGO_ENABLED = 0;
  };
  python = pkgs.python3.withPackages (ps: [ ps.selenium ]);
  browsers = pkgs.writeText "browsers.py" ''
    import sys
    from selenium import webdriver
    from selenium.webdriver.firefox.service import Service as FService
    from selenium.webdriver.chrome.service import Service as CService

    kind, url, name, profile = sys.argv[1:5]
    if kind == "firefox":
        o = webdriver.FirefoxOptions()
        o.add_argument("-headless")
        o.add_argument("-profile")
        o.add_argument(profile)
        o.binary_location = "${pkgs.firefox}/bin/firefox"
        d = webdriver.Firefox(options=o, service=FService("${pkgs.geckodriver}/bin/geckodriver"))
    else:
        o = webdriver.ChromeOptions()
        o.add_argument("--headless=new")
        o.add_argument("--no-sandbox")
        o.binary_location = "${pkgs.chromium}/bin/chromium"
        d = webdriver.Chrome(options=o, service=CService("${pkgs.chromedriver}/bin/chromedriver"))
    d.set_page_load_timeout(30)
    try:
        d.get(url)
        src = d.page_source
    except Exception as e:
        src = "error: " + str(e)
    d.quit()
    reached = ("catrust-reached-" + name) in src
    print("reached" if reached else "refused: " + src[:300].replace("\n", " "))
  '';
in
{
  name = "spike-ca-trust";

  nodes.machine = {
    environment.systemPackages = [
      catrust
      python
      pkgs.openssl
      pkgs.curl
      pkgs.gnutls
      pkgs.nss.tools
      pkgs.firefox
      pkgs.chromium
    ];
    networking.extraHosts = ''
      127.0.0.1 web.acme.internal evil.example.com
    '';
    virtualisation.memorySize = 4096;
    virtualisation.cores = 2;
  };

  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.succeed("ip addr add 10.87.0.5/32 dev lo && ip addr add 192.0.2.10/32 dev lo")
    machine.succeed("catrust gen /tmp/pki")
    print(machine.succeed("catrust verify /tmp/pki"))
    machine.succeed("systemd-run --unit catrust catrust serve /tmp/pki")
    machine.wait_for_open_port(8441)
    machine.wait_for_open_port(8448)

    cases = [l.split() for l in machine.succeed("catrust cases").strip().splitlines()]
    # The trust stores of a user: a Firefox profile and the NSS database of Chromium.
    machine.succeed(
        "mkdir -p /tmp/ffprofile /root/.pki/nssdb && "
        "certutil -N -d sql:/tmp/ffprofile --empty-password && "
        "certutil -A -n catrust -t C,, -i /tmp/pki/root.pem -d sql:/tmp/ffprofile && "
        "certutil -N -d sql:/root/.pki/nssdb --empty-password && "
        "certutil -A -n catrust -t C,, -i /tmp/pki/root.pem -d sql:/root/.pki/nssdb"
    )

    def is_ip(h):
        return h[0].isdigit()

    def run(client, name, port, host):
        url = f"https://{host}:{port}/"
        if client == "openssl":
            check = f"-verify_ip {host}" if is_ip(host) else f"-verify_hostname {host}"
            sni = "" if is_ip(host) else f"-servername {host}"
            rc, out = machine.execute(
                f"openssl s_client -connect {host}:{port} {sni} {check} -verify_return_error "
                f"-CAfile /tmp/pki/root.pem </dev/null 2>&1"
            )
            return rc == 0, out.strip().splitlines()[-1] if out.strip() else ""
        if client == "curl":
            rc, out = machine.execute(f"curl -sS --max-time 10 --cacert /tmp/pki/root.pem {url} 2>&1")
            return rc == 0 and f"catrust-reached-{name}" in out, out.strip()[:200]
        if client == "gnutls":
            rc, out = machine.execute(
                f"gnutls-cli --x509cafile /tmp/pki/root.pem -p {port} {host} </dev/null 2>&1"
            )
            last = [l for l in out.splitlines() if "Status" in l or "rror" in l or "verif" in l]
            return rc == 0, " | ".join(last)[:200]
        profile = "/tmp/ffprofile" if client == "firefox" else "-"
        rc, out = machine.execute(f"HOME=/root timeout 120 python3 ${browsers} {client} {url} {name} {profile} 2>&1")
        return out.strip().endswith("reached") or out.strip().startswith("reached"), out.strip()[-200:]

    table = []
    bad_control = []
    for client in ["openssl", "curl", "gnutls", "firefox", "chromium"]:
        for name, port, host, want in cases:
            ok, detail = run(client, name, port, host)
            got = "accept" if ok else "refuse"
            mark = "PASS" if got == want else "FAIL"
            if name in ("ok", "ok-ip") and not ok:
                bad_control.append(f"{client} {name}")
            table.append(f"{client:9} {mark} {name:11} want={want:6} got={got:6} {detail}")
            print(table[-1])

    print("===== the table of the spike ca-trust =====")
    print("\n".join(table))
    print("=====")
    assert not bad_control, f"a control was refused (a fault of the setup): {bad_control}"
  '';
}
