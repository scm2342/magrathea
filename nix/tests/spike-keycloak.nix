# Spike S7-3 (plan 32, §2.10): the behaviour of Keycloak as the IdP of Magrathea. Not part of check (a spike, slow):
# vm-test spike-keycloak (legacyPackages.spikes). One VM: Keycloak over HTTP, curl and htmlq as the client, a
# listener for back-channel logout. The answers go into plans/spikes/keycloak.md.
{ pkgs, ... }:
let
  admin = "admin-password-1";
  realm = {
    enabled = true;
    realm = "corp";
    # The rotation of refresh tokens with the detection of a second use (plan 32, §2.6).
    revokeRefreshToken = true;
    refreshTokenMaxReuse = 0;
    groups = [ { name = "eng"; } ];
    users = [
      {
        username = "alice";
        email = "alice@example.org";
        firstName = "Alice";
        lastName = "A";
        enabled = true;
        emailVerified = true;
        groups = [ "/eng" ];
        # A realm from JSON gives no default roles: the offline tokens need the role offline_access.
        realmRoles = [ "offline_access" ];
        credentials = [
          {
            type = "password";
            temporary = false;
            value = "alice-password-1";
          }
        ];
      }
    ];
    clients = [
      {
        clientId = "mg-native";
        publicClient = true;
        standardFlowEnabled = true;
        directAccessGrantsEnabled = true;
        redirectUris = [ "http://127.0.0.1/*" ];
        optionalClientScopes = [ "offline_access" ];
        attributes = {
          "oauth2.device.authorization.grant.enabled" = "true";
          "pkce.code.challenge.method" = "S256";
          "backchannel.logout.url" = "http://127.0.0.1:9999/backchannel";
          "backchannel.logout.session.required" = "true";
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
      {
        clientId = "mg-device";
        publicClient = true;
        standardFlowEnabled = false;
        attributes."oauth2.device.authorization.grant.enabled" = "true";
      }
    ];
  };
  realmJson = pkgs.writeText "realm.json" (builtins.toJSON realm);
  listener = pkgs.writeText "listener.py" ''
    import http.server
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            with open("/tmp/backchannel.log", "a") as f:
                f.write(self.path + " " + self.rfile.read(n).decode() + "\n")
            self.send_response(200)
            self.end_headers()
    http.server.HTTPServer(("127.0.0.1", 9999), H).serve_forever()
  '';
in
{
  name = "spike-keycloak";

  nodes.idp =
    { pkgs, ... }:
    {
      virtualisation.memorySize = 3072;
      services.keycloak = {
        enable = true;
        initialAdminPassword = admin;
        settings = {
          hostname = "http://127.0.0.1:8080";
          http-enabled = true;
          http-port = 8080;
          hostname-strict = false;
        };
        database.passwordFile = "${pkgs.writeText "db" "db-password-1"}";
      };
      environment.systemPackages = [
        pkgs.htmlq
        pkgs.jq
        pkgs.python3
      ];
    };

  testScript = ''
    import json, base64, shlex
    K = "http://127.0.0.1:8080"
    R = K + "/realms/corp/protocol/openid-connect"
    results = {}

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def note(key, value):
        results[key] = value
        show(key, value)

    def claims(jwt):
        p = jwt.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))

    def token(*fields):
        args = " ".join("-d " + shlex.quote(f) for f in fields)
        return json.loads(idp.succeed(f"curl -s {args} {R}/token"))

    def admin_header():
        idp.succeed(f"curl -sf -d client_id=admin-cli -d username=admin -d password=${admin} -d grant_type=password "
                    f"{K}/realms/master/protocol/openid-connect/token | jq -r '\"Authorization: bearer \" + .access_token' > /tmp/ah")

    def browser_login(query, user="alice", password="alice-password-1"):
        # The login form of Keycloak through curl: the redirect (Location) or the page after the login.
        idp.succeed("rm -f /tmp/cj")
        idp.succeed(f"curl -sf -c /tmp/cj -b /tmp/cj '{R}/auth?{query}' > /tmp/form.html")
        action = idp.succeed("htmlq '#kc-form-login' --attribute action --filename /tmp/form.html").strip()
        return idp.succeed(f"curl -s -o /tmp/after.html -w '%{{http_code}} %{{redirect_url}}' -c /tmp/cj -b /tmp/cj "
                           f"-d username={user} -d password={password} -d credentialId= '{action}'")

    idp.start()
    idp.wait_for_unit("keycloak.service")
    idp.wait_for_open_port(8080)
    idp.wait_until_succeeds(f"curl -sf {K}/realms/master", timeout=300)
    admin_header()
    idp.succeed(f"curl -sf -H @/tmp/ah -X POST -H 'Content-Type: application/json' -d @${realmJson} {K}/admin/realms")
    idp.succeed("systemd-run --unit backchannel ${pkgs.python3}/bin/python3 ${listener}")
    uid = idp.succeed(f"curl -sf -H @/tmp/ah '{K}/admin/realms/corp/users?username=alice' | jq -r '.[0].id'").strip()

    with subtest("discovery: the endpoints and the grants"):
        d = json.loads(idp.succeed(f"curl -sf {K}/realms/corp/.well-known/openid-configuration"))
        note("discovery", json.dumps({k: d.get(k) for k in ("device_authorization_endpoint", "backchannel_logout_supported",
             "backchannel_logout_session_supported", "end_session_endpoint", "grant_types_supported",
             "code_challenge_methods_supported")}, indent=1))

    with subtest("the loopback redirect with any port (RFC 8252, 7.3)"):
        for port in (54321, 61000):
            q = (f"client_id=mg-native&response_type=code&scope=openid&redirect_uri=http%3A%2F%2F127.0.0.1%3A{port}%2Fcb"
                 "&code_challenge=pVYNiQ7V_O7F7rD4nFKn891wCWv8ktLirdsc1_uk5P4&code_challenge_method=S256&state=s1&nonce=n1")
            note(f"loopback port {port}", browser_login(q))

    def device_grant(client, pkce):
        extra = ("-d code_challenge=pVYNiQ7V_O7F7rD4nFKn891wCWv8ktLirdsc1_uk5P4 -d code_challenge_method=S256 " if pkce else "")
        da = json.loads(idp.succeed(f"curl -s -d client_id={client} -d scope=openid {extra}{R}/auth/device"))
        if "device_code" not in da:
            return f"device authorization: {da}"
        # The user opens the verification URL in a browser, logs in and confirms.
        idp.succeed("rm -f /tmp/cj")
        idp.succeed(f"curl -sf -L -c /tmp/cj -b /tmp/cj '{da['verification_uri_complete']}' > /tmp/dev.html")
        action = idp.succeed("htmlq '#kc-form-login' --attribute action --filename /tmp/dev.html").strip()
        idp.succeed(f"curl -s -L -c /tmp/cj -b /tmp/cj -d username=alice -d password=alice-password-1 -d credentialId= "
                    f"'{action}' > /tmp/dev2.html")
        consent = idp.execute("htmlq 'form' --attribute action --filename /tmp/dev2.html")[1].strip().splitlines()
        if consent:
            action = consent[0] if consent[0].startswith("http") else K + consent[0]
            idp.succeed(f"curl -s -L -c /tmp/cj -b /tmp/cj -d accept=Yes '{action}' > /tmp/dev3.html")
        fields = ["grant_type=urn:ietf:params:oauth:grant-type:device_code", f"device_code={da['device_code']}", f"client_id={client}"]
        if pkce:
            fields.append("code_verifier=dBjftJeZ4CVP-mB92K9uhyHvYXBn0lrs0bA6KChmqUo")
        t = token(*fields)
        return json.dumps({k: t.get(k) for k in ("error", "error_description")}) if "error" in t else \
            "tokens: " + ", ".join(sorted(k for k in t if k.endswith("token")))

    with subtest("the device grant"):
        note("device grant, client with PKCE (S256)", device_grant("mg-native", True))
        note("device grant, client without PKCE", device_grant("mg-device", False))

    def err(t):
        return json.dumps({k: t.get(k) for k in ("error", "error_description")}) if "error" in t else "valid"

    def pw(scope):
        return token("grant_type=password", "client_id=mg-native", "username=alice", "password=alice-password-1", f"scope={scope}")

    def refresh(t):
        return token("grant_type=refresh_token", "client_id=mg-native", f"refresh_token={t.get('refresh_token', 'none')}")

    with subtest("refresh: fresh claims, rotation, a second use, logout, disable"):
        a = pw("openid")
        note("login id_token claims", json.dumps({k: claims(a["id_token"]).get(k) for k in ("sub", "groups", "auth_time", "sid", "email")}))
        a1 = refresh(a)
        note("refresh: an id_token with groups", str(claims(a1["id_token"]).get("groups") if "id_token" in a1 else err(a1)))
        note("refresh: a new refresh token (rotation)", str(a1.get("refresh_token") != a.get("refresh_token")))
        note("refresh: a second use of the old token", err(refresh(a)))
        note("refresh: the new token after the second use of the old one", err(refresh(a1)))
        # The baseline: an offline token, refreshed at once; its type.
        base = pw("openid offline_access")
        note("offline token: the type of the refresh token", str(claims(base["refresh_token"]).get("typ")) if "refresh_token" in base else err(base))
        note("offline refresh at once (the baseline)", err(refresh(base)))
        # A group change at the IdP: in the claims at the next refresh (offline token)?
        b = pw("openid offline_access")
        admin_header()
        gid = idp.succeed(f"curl -sf -H @/tmp/ah -X POST -H 'Content-Type: application/json' -d '{{\"name\": \"ops\"}}' "
                          f"-w '%{{redirect_url}}' {K}/admin/realms/corp/groups").strip().split("/")[-1]
        idp.succeed(f"curl -sf -H @/tmp/ah -X PUT {K}/admin/realms/corp/users/{uid}/groups/{gid}")
        b1 = refresh(b)
        note("offline refresh after a new group: groups", str(claims(b1["id_token"]).get("groups") if "id_token" in b1 else err(b1)))
        # Logout of all sessions of the user (as "sign out everywhere"): an online and an offline token.
        c, d = pw("openid"), pw("openid offline_access")
        idp.succeed(f"curl -sf -H @/tmp/ah -X POST {K}/admin/realms/corp/users/{uid}/logout")
        note("online refresh after a logout of the sessions", err(refresh(c)))
        note("offline refresh after a logout of the sessions", err(refresh(d)))
        # A disable of the user: an online and an offline token.
        f = pw("openid")
        e = pw("openid offline_access")
        idp.succeed(f"curl -sf -H @/tmp/ah -X PUT -H 'Content-Type: application/json' -d '{{\"enabled\": false}}' {K}/admin/realms/corp/users/{uid}")
        note("online refresh after a disable", err(refresh(f)))
        note("offline refresh after a disable", err(refresh(e)))
        idp.succeed(f"curl -sf -H @/tmp/ah -X PUT -H 'Content-Type: application/json' -d '{{\"enabled\": true}}' {K}/admin/realms/corp/users/{uid}")
        # The offline token of before the disable, after the enable again.
        note("offline refresh of the old token after the enable", err(refresh(e)))

    with subtest("back-channel logout, max_age and auth_time"):
        q = ("client_id=mg-native&response_type=code&scope=openid&redirect_uri=http%3A%2F%2F127.0.0.1%3A54321%2Fcb"
             "&code_challenge=pVYNiQ7V_O7F7rD4nFKn891wCWv8ktLirdsc1_uk5P4&code_challenge_method=S256&state=s2&nonce=n2&max_age=0")
        out = browser_login(q)
        note("login with max_age=0", out)
        code = out.split("code=")[-1].split("&")[0] if "code=" in out else ""
        t = token("grant_type=authorization_code", "client_id=mg-native", f"code={code}",
                  "redirect_uri=http://127.0.0.1:54321/cb", "code_verifier=dBjftJeZ4CVP-mB92K9uhyHvYXBn0lrs0bA6KChmqUo")
        note("code exchange of the max_age login", err(t))
        if "id_token" in t:
            note("auth_time in the id_token", str(claims(t["id_token"]).get("auth_time")))
        admin_header()
        idp.succeed(f"curl -sf -H @/tmp/ah -X POST {K}/admin/realms/corp/users/{uid}/logout")
        idp.sleep(3)
        _, bclog = idp.execute("cat /tmp/backchannel.log")
        note("back-channel logout tokens", bclog[:600] if bclog else "none")
        if "logout_token=" in bclog:
            lt = bclog.split("logout_token=")[1].split()[0].split("&")[0]
            note("logout token claims", json.dumps(claims(lt)))

    show("RESULTS", json.dumps(results, indent=1))
  '';
}
