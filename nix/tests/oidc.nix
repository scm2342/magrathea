# Release 0.21 (plan 32, step e): OIDC with Keycloak (the setup of the spike S7-3). The owner configures the IdP, the
# identity rules and a join file without a token; a user of the IdP enrolls a device with the loopback flow (the
# first login makes the user, with the group of the rules); a disable at the IdP makes the device lapsed through the
# refresher; after the enable, a login with OIDC resumes it. Plan 68 (ADR-0099): with a confirmation limit of 8 hours,
# the loopback flow sends max_age and the device grant prompt=login; the auth_time of Keycloak confirms the device.
{ magratheaModule, magrathea }:
let
  admin = "admin-password-1";
  realm = {
    enabled = true;
    realm = "corp";
    # The server node and the laptop are not local to Keycloak: without TLS in this test, no "external" HTTPS.
    sslRequired = "none";
    groups = [ { name = "eng"; } ];
    users = [
      {
        username = "dave";
        email = "dave@example.org";
        firstName = "Dave";
        lastName = "D";
        enabled = true;
        emailVerified = true;
        groups = [ "/eng" ];
        # A realm from JSON gives no default roles: the offline tokens need the role offline_access (spike S7-3).
        realmRoles = [ "offline_access" ];
        credentials = [
          {
            type = "password";
            temporary = false;
            value = "dave-password-1";
          }
        ];
      }
    ];
    clients = [
      {
        clientId = "mg-native";
        publicClient = true;
        standardFlowEnabled = true;
        redirectUris = [ "http://127.0.0.1/*" ];
        # Magrathea asks for the scopes openid, profile and email (and offline_access with the coupling account): a
        # client from JSON needs them (else "Invalid scopes"; found by this test).
        defaultClientScopes = [
          "basic"
          "profile"
          "email"
          "roles"
        ];
        optionalClientScopes = [ "offline_access" ];
        attributes = {
          "oauth2.device.authorization.grant.enabled" = "true";
          "pkce.code.challenge.method" = "S256";
        };
        protocolMappers = [
          {
            name = "groups";
            protocol = "openid-connect";
            protocolMapper = "oidc-group-membership-mapper";
            config = {
              "claim.name" = "groups";
              "full.path" = "false";
              "id.token.claim" = "true";
              "access.token.claim" = "true";
              "userinfo.token.claim" = "true";
            };
          }
        ];
      }
    ];
  };
in
{
  name = "oidc";

  nodes = {
    idp =
      { pkgs, ... }:
      {
        virtualisation.memorySize = 3072;
        networking.firewall.allowedTCPPorts = [ 8080 ];
        services.keycloak = {
          enable = true;
          initialAdminPassword = admin;
          settings = {
            hostname = "http://idp:8080";
            http-enabled = true;
            http-port = 8080;
            hostname-strict = false;
          };
          database.passwordFile = "${pkgs.writeText "db" "db-password-1"}";
        };
        environment.systemPackages = [ pkgs.jq ];
      };
    server = {
      imports = [ magratheaModule ];
      services.magrathea.package = magrathea;
      services.magrathea.server.enable = true;
      # Only for this test: the refresher refreshes every 10 s (the setting has at least 5 minutes).
      systemd.services.magrathea-server.environment.MAGRATHEA_OIDC_REFRESH_INTERVAL = "10s";
    };
    owner =
      { pkgs, ... }:
      {
        networking.firewall.trustedInterfaces = [ "mg0" ];
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          magrathea
          pkgs.oath-toolkit
        ];
      };
    laptop =
      { pkgs, ... }:
      {
        networking.firewall.trustedInterfaces = [ "mg0" ];
        users.users.dave.isNormalUser = true;
        virtualisation.memorySize = 2048;
        environment.systemPackages = [
          magrathea
          pkgs.curl
          pkgs.htmlq
          (pkgs.writeShellScriptBin "oidc-gui-driver" ''
            export CHROMIUM=${pkgs.chromium}/bin/chromium CHROMEDRIVER=${pkgs.chromedriver}/bin/chromedriver
            exec ${pkgs.python3.withPackages (p: [ p.selenium ])}/bin/python3 ${./oidc-gui-driver.py} "$@"
          '')
        ];
      };
  };

  testScript = ''
    import json
    import re
    import shlex

    K = "http://idp:8080"
    L = "http://127.0.0.1:8080"  # the admin API of the realm master (HTTPS for external addresses)

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_user(user, cmd):
        return "su - " + user + " -c " + shlex.quote(cmd)

    def up(machine, user, args):
        machine.succeed(f"SUDO_USER={user} setsid magrathea up {args} >> /tmp/up.log 2>&1 &")

    def diagnose():
        for m in (owner, laptop):
            _, out = m.execute("cat /tmp/up.log /tmp/login.log 2>/dev/null | tail -n 40")
            show(f"{m.name} logs", out)
        _, out = server.execute("journalctl -u magrathea-server --no-pager | tail -n 60")
        show("server", out)

    def browser(url_file):
        # The browser of dave on the laptop: the login form of Keycloak; the redirect goes to the listener of the
        # frontend on 127.0.0.1 (curl -L follows it).
        laptop.wait_until_succeeds(f"grep -qo 'http://idp:8080/[^ ]*' {url_file}", timeout=120)
        url = laptop.succeed(f"grep -o 'http://idp:8080/[^ ]*' {url_file} | head -n 1").strip()
        laptop.succeed("rm -f /tmp/cj")
        laptop.succeed(f"curl -sf -c /tmp/cj -b /tmp/cj {shlex.quote(url)} > /tmp/form.html")
        action = laptop.succeed("htmlq '#kc-form-login' --attribute action --filename /tmp/form.html").strip()
        out = laptop.succeed(f"curl -s -L -c /tmp/cj -b /tmp/cj -d username=dave -d password=dave-password-1 "
                             f"-d credentialId= {shlex.quote(action)}")
        show("the page after the login", out)
        return out

    def keycloak_admin(method, path, data=None):
        # The initial admin of Keycloak can come some seconds after the port.
        idp.wait_until_succeeds(f"curl -sf -d client_id=admin-cli -d username=admin -d password=${admin} -d grant_type=password "
                                f"{L}/realms/master/protocol/openid-connect/token > /tmp/at.json", timeout=120)
        idp.succeed("jq -r '\"Authorization: bearer \" + .access_token' /tmp/at.json > /tmp/ah")
        body = f"-H 'Content-Type: application/json' -d {shlex.quote(json.dumps(data))}" if data is not None else ""
        return idp.succeed(f"curl -sf -H @/tmp/ah -X {method} {body} {L}{path}")

    start_all()
    for m in (server, owner, laptop):
        m.wait_for_unit("multi-user.target")
    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    try:
        with subtest("Keycloak with the realm corp"):
            idp.wait_for_unit("keycloak.service")
            idp.wait_for_open_port(8080)
            idp.wait_until_succeeds(f"curl -sf {K}/realms/master", timeout=300)
            keycloak_admin("POST", "/admin/realms", json.loads(r"""${builtins.toJSON realm}"""))
            laptop.wait_until_succeeds(f"curl -sf {K}/realms/corp/.well-known/openid-configuration", timeout=60)

        with subtest("the owner: the server node, the join, a login"):
            server.succeed(f"magrathea-server-init -network home -owner alice -endpoint {server_ip} "
                           "-cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            text = server.succeed("cat /var/lib/magrathea-server/owner.mgjoin").strip()
            owner.succeed(f"echo '{text}' > /root/owner.mgjoin && chmod 0600 /root/owner.mgjoin")
            up(owner, "alice", "-yes -name owner-pc /root/owner.mgjoin")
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
            owner.succeed(f"oathtool --totp -b $(cat {secret}) | " + as_user("alice", "magrathea login -password-file /tmp/pass"))

        with subtest("the IdP, the identity rules and the join file without a token"):
            owner.succeed(as_user("alice", "magrathea admin -yes idp put -name corp -issuer http://idp:8080/realms/corp "
                                           "-browser-client mg-native -insecure-http"))
            owner.succeed(as_user("alice", "magrathea admin -yes group create developers"))
            rules = "keep corp groups: list(string)\ngrant corp if '\"eng\" in claims.groups' give group:developers\nenroll corp mode auto\n"
            owner.succeed(f"printf %s {shlex.quote(rules)} > /tmp/rules && chmod 0644 /tmp/rules")
            show("rules", owner.succeed("cat /tmp/rules"))
            owner.succeed(as_user("alice", "magrathea admin -yes idp rules set /tmp/rules"))
            show("idp show", owner.succeed(as_user("alice", "magrathea admin -yes idp show corp")))
            owner.succeed(as_user("alice", "magrathea admin -yes idp descriptor -out /tmp/corp.mgjoin corp"))
            text = owner.succeed("cat /tmp/corp.mgjoin").strip()
            laptop.succeed(f"echo '{text}' > /root/corp.mgjoin")

        with subtest("dave enrolls with the loopback flow: the first login makes the user"):
            up(laptop, "dave", "-yes -no-browser -name dave-pc /root/corp.mgjoin")
            out = browser("/tmp/up.log")
            assert "login is complete" in out, out
            laptop.wait_until_succeeds("test -s /home/dave/.local/state/magrathea/run/agent.pid", timeout=60)
            users = owner.succeed(as_user("alice", "magrathea admin -yes user list"))
            show("users", users)
            assert re.search(r"^dave\s+active.*IdP corp", users, re.M), users
            groups = owner.succeed(as_user("alice", "magrathea admin -yes group list"))
            show("groups", groups)
            assert "dave" in groups, groups
            devices = owner.succeed(as_user("alice", "magrathea admin -yes device list"))
            show("devices", devices)
            assert re.search(r"dave-pc.*active", devices), devices

        with subtest("a disable at the IdP: the refresher lapses dave"):
            uid = json.loads(keycloak_admin("GET", "/admin/realms/corp/users?username=dave"))[0]["id"]
            keycloak_admin("PUT", f"/admin/realms/corp/users/{uid}", {"enabled": False})
            owner.wait_until_succeeds(as_user("alice", "magrathea admin -yes device list | grep dave-pc | grep -q lapsed"), timeout=180)
            show("users after the lapse", owner.succeed(as_user("alice", "magrathea admin -yes user list")))

        with subtest("after the enable, a login with OIDC resumes the device"):
            keycloak_admin("PUT", f"/admin/realms/corp/users/{uid}", {"enabled": True})
            # setsid and no open output: the test driver does not wait for the login in the background.
            laptop.succeed("rm -f /tmp/login.log /tmp/login.rc; setsid sh -c " + shlex.quote(
                as_user("dave", "magrathea login -idp corp -no-browser") + " > /tmp/login.log 2>&1; echo $? > /tmp/login.rc")
                + " < /dev/null > /dev/null 2>&1 &")
            browser("/tmp/login.log")
            laptop.wait_until_succeeds("test -s /tmp/login.rc", timeout=60)
            assert laptop.succeed("cat /tmp/login.rc").strip() == "0", laptop.succeed("cat /tmp/login.log")
            owner.wait_until_succeeds(as_user("alice", "magrathea admin -yes device list | grep dave-pc | grep -q active"), timeout=60)
            show("whoami of dave", laptop.succeed(as_user("dave", "magrathea whoami")))

        with subtest("the login with the IdP in the web GUI: a real browser comes back with the cookie"):
            # The redirect of the IdP comes from another site; the cookie of the GUI is SameSite=Strict, and the
            # page after the login must still get it (Safari showed "not authorized").
            laptop.succeed(as_user("dave", "magrathea logout || true"))
            laptop.succeed(as_user("dave", "setsid magrathea gui -no-browser -idle-stop 0 > /tmp/gui.out 2>&1 < /dev/null &"))
            laptop.wait_until_succeeds("grep -q 'Magrathea GUI: http://localhost:' /tmp/gui.out", timeout=60)
            m = re.search(r"(http://localhost:\d+/s/[A-Za-z0-9_-]+/#\S+)", laptop.succeed("cat /tmp/gui.out"))
            assert m is not None, laptop.succeed("cat /tmp/gui.out")
            out = laptop.succeed(as_user("dave", f"oidc-gui-driver '{m.group(1)}' corp dave dave-password-1 2>&1"))
            show("oidc-gui-driver", out)
            show("whoami of dave after the GUI login", laptop.succeed(as_user("dave", "magrathea whoami")))

        # Plan 68 (ADR-0099, questions 594, 599, 600): a confirmation limit of 8 hours for the group of dave. The node
        # asks the IdP for a fresh authentication (max_age = 1/2 of the limit; prompt=login for the device grant), and
        # checks the auth_time of the ID token of Keycloak.
        def login_bg(args):
            laptop.succeed("rm -f /tmp/login.log /tmp/login.rc; setsid sh -c " + shlex.quote(
                as_user("dave", "magrathea login -idp corp -no-browser " + args) +
                " > /tmp/login.log 2>&1; echo $? > /tmp/login.rc") + " < /dev/null > /dev/null 2>&1 &")

        def login_done():
            laptop.wait_until_succeeds("test -s /tmp/login.rc", timeout=120)
            out = laptop.succeed("cat /tmp/login.log")
            show("login", out)
            assert laptop.succeed("cat /tmp/login.rc").strip() == "0", out
            return out

        with subtest("plan 68: a confirmation limit of 8 hours; the loopback flow sends max_age; auth_time confirms"):
            out = owner.succeed(as_user("alice", "magrathea admin -yes group idle developers -confirm 8h") + " 2>&1")
            show("group idle developers -confirm 8h", out)
            out = owner.succeed(as_user("alice", "magrathea admin -yes user idle dave"))
            show("user idle dave", out)
            assert "confirmation 8 h (group:developers)" in out, out
            login_bg("")
            browser("/tmp/login.log")
            out = login_done()
            url = laptop.succeed("grep -o 'http://idp:8080/[^ ]*' /tmp/login.log | head -n 1").strip()
            show("the authorization URL", url)
            assert "max_age=14400" in url and "prompt=login" not in url, url
            assert "Network access until" in out or "The network access did not change" in out, out
            assert "did not ask for your login" not in out, out
            out = owner.succeed(as_user("alice", "magrathea admin -yes idp list"))
            show("idp list", out)
            assert "auth_time:" not in out, out  # Keycloak sends auth_time

        with subtest("plan 68: the device grant with prompt=login against Keycloak: auth_time confirms"):
            login_bg("-device")
            laptop.wait_until_succeeds("grep -q '(or open http://idp:8080/' /tmp/login.log", timeout=120)
            url = laptop.succeed("grep -o '(or open http://idp:8080/[^ )]*' /tmp/login.log | head -n 1").strip()[len("(or open "):]
            show("the verification URL", url)
            # The cookie jar of the loopback login: Keycloak has a session of dave; prompt=login asks again.
            laptop.succeed(f"curl -sf -L -c /tmp/cj -b /tmp/cj {shlex.quote(url)} > /tmp/device.html")
            show("the device page", laptop.succeed("head -c 3000 /tmp/device.html"))
            action = laptop.succeed("htmlq '#kc-form-login' --attribute action --filename /tmp/device.html").strip()
            assert action != "", "Keycloak did not ask for the login (prompt=login)"
            out = laptop.succeed(f"curl -s -L -c /tmp/cj -b /tmp/cj -d username=dave -d password=dave-password-1 "
                                 f"-d credentialId= {shlex.quote(action)}")
            show("the page after the device login", out[:3000])
            consent = laptop.succeed("echo " + shlex.quote(out) + " | htmlq 'form' --attribute action").strip()
            if "accept" in out and consent:
                consent = consent.splitlines()[0]
                if consent.startswith("/"):  # the consent form of Keycloak has a relative action
                    consent = "http://idp:8080" + consent
                out = laptop.succeed(f"curl -s -L -c /tmp/cj -b /tmp/cj -d accept=Yes {shlex.quote(consent)}")
                show("the page after the consent", out[:3000])
            out = login_done()
            assert "Network access until" in out or "The network access did not change" in out, out
    except Exception:
        diagnose()
        raise
  '';
}
