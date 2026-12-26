# Release 0.36 (plan 42 §3.3, ADR-0072): the NetworkManager VPN plugin. The laptop runs NetworkManager; alice (a member
# of magrathea-users) has an active session (the autologin of a getty) and runs the tray. The tray adds the profile
# with the permissions of alice and activates it, because the tunnel is up; NetworkManager does not change the
# interface of Nebula, its routes or its DNS. alice disconnects and connects in NetworkManager (nmcli, as the menu of
# the desktop): the agent follows. A disconnect and a connect by the CLI: the profile follows. bob does not see the
# profile. The admin locks connection.user_disconnect to deny: a disconnect in NetworkManager is refused, and the tray
# activates the profile again. "Forget network" removes the profile. ADR-0084: a deactivation by NetworkManager itself
# (networking off, as a sleep) and a disconnect with vpn.data disconnect=ignore do not switch the agent. Plan 68
# (ADR-0099): with connection.end_session and a confirmation limit of 1 hour, a disconnect in NetworkManager ends the
# network access; a connect then fails ("login failed"), and after a login the tray activates the profile again.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "nm-plugin";

  nodes = {
    server = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        services.magrathea.tray.enable = true;
        networking.networkmanager.enable = true;
        networking.networkmanager.logLevel = "DEBUG";
        # The underlay of Nebula (the static address of the test network): NetworkManager does not manage it, so
        # `nmcli networking off` (the subtest of ADR-0084) does not remove the address. The profile uses eth0.
        networking.networkmanager.unmanaged = [ "eth1" ];
        services.getty.autologinUser = "alice"; # an active local session (polkit of NetworkManager)
        users.users.alice.isNormalUser = true;
        users.users.bob.isNormalUser = true;
        environment.systemPackages = [
          pkgs.oath-toolkit
          pkgs.dbus
          (pkgs.python3.withPackages (ps: [
            ps.dbus-python
            ps.pygobject3
          ]))
        ];
        environment.etc."tray-desktop.py".source = ./tray-desktop.py;
      };
  };

  testScript = ''
    import re
    import shlex
    import time

    start_all()
    for m in (server, laptop):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def as_alice(cmd):
        return "su - alice -c " + shlex.quote(cmd)

    profile = "'Magrathea home'"

    def in_session(cmd):
        # A command in the user manager of alice, as the tray: polkit counts it as her active session (the menu of a
        # desktop). `su - alice` opens a session without a seat, and NetworkManager wants the password of an admin.
        uid = laptop.succeed("id -u alice").strip()
        return (f"runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/{uid} systemd-run --user --wait --pipe --quiet "
                + cmd)

    def nm_state():
        rc, out = laptop.execute(f"nmcli -g GENERAL.STATE connection show {profile} 2>/dev/null")
        return out.strip() or "inactive"

    def diagnose():
        for unit in ("magrathea-agent", "magrathea-nebula", "NetworkManager"):
            _, out = laptop.execute(f"journalctl -u {unit} --no-pager | grep -v '<debug>' | tail -n 60")
            show(f"laptop {unit}", out)
        _, out = laptop.execute("journalctl _SYSTEMD_USER_UNIT=magrathea-tray.service --no-pager | tail -n 60")
        show("laptop magrathea-tray (user unit)", out)
        _, out = laptop.execute("journalctl --no-pager | grep -i nm-plugin | tail -n 40")
        show("laptop nm-plugin", out)
        _, out = laptop.execute("journalctl -u NetworkManager --no-pager | grep -iE 'vpn|magrathea|auth' | tail -n 80")
        show("laptop NetworkManager VPN", out)
        _, out = laptop.execute("nmcli connection show; loginctl list-sessions; loginctl show-user alice")
        show("laptop NetworkManager and sessions", out)

    found = re.search(r"inet (\S+)/", server.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    server_ip = found.group(1)

    def overlay():
        # The interface of Nebula, its addresses, its routes, its link DNS, and the routes of other devices to the
        # overlay (NetworkManager must not add one).
        dev = laptop.succeed("ip -o -4 addr show | grep ' 10\\.87\\.' | awk '{print $2}'").strip()
        out = laptop.succeed(
            f"ip -o addr show dev {dev} | sed 's/valid_lft.*//'; ip route show table all dev {dev}; "
            f"resolvectl dns {dev} 2>/dev/null || true; resolvectl domain {dev} 2>/dev/null || true; "
            "ip route show table main | grep '10\\.87\\.' | grep -v " + dev + " || true"
        )
        # The index of the interface changes with each start of Nebula.
        return dev, re.sub(r"(?m)^\d+: ", "", out)

    def same_overlay(ref, timeout=30):
        # After a start of Nebula, the agent sets the link DNS some seconds later.
        now = overlay()
        for _ in range(timeout):
            if now == ref:
                return
            laptop.sleep(1)
            now = overlay()
        import difflib
        show("the difference of the overlay", "\n".join(difflib.unified_diff(ref[1].splitlines(), now[1].splitlines(), lineterm="")))
        raise AssertionError("NetworkManager changed the overlay")

    try:
        with subtest("setup: the network, the join (as root), the session and the tray of alice"):
            server.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                           f"-endpoint {server_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            server.wait_for_open_port(4242)
            data = server.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo {data} | base64 -d > /tmp/owner.mgjoin")
            laptop.succeed("magrathea-join -yes -name laptop /tmp/owner.mgjoin")
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            laptop.wait_for_unit("NetworkManager.service")
            show("the plugin files", laptop.succeed("ls -l /etc/NetworkManager/VPN/; cat /etc/NetworkManager/VPN/*.name"))
            uid = laptop.succeed("id -u alice").strip()
            laptop.wait_until_succeeds("loginctl show-user alice -p State | grep -q active", timeout=60)
            laptop.wait_for_unit(f"user@{uid}.service")
            env = "--uid=alice -p Environment=HOME=/home/alice -p Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus"
            laptop.succeed(f"systemd-run {env} --unit tray-bus dbus-daemon --session --address=unix:path=/tmp/bus --nofork")
            laptop.wait_for_file("/tmp/bus")
            laptop.succeed(f"systemd-run {env} --unit tray-desktop python3 /etc/tray-desktop.py")
            laptop.wait_for_file("/tmp/tray.json")
            user = f"runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/{uid} systemctl --user"
            laptop.succeed(f"{user} set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus")
            reference = overlay()
            show("the overlay before NetworkManager", reference[1])
            laptop.succeed(f"{user} start magrathea-tray.service")

        with subtest("the tray adds the profile of alice and activates it (the tunnel is up)"):
            laptop.wait_until_succeeds(f"nmcli connection show {profile}", timeout=60)
            perms = laptop.succeed(f"nmcli -g connection.permissions,vpn.service-type,connection.autoconnect connection show {profile}")
            show("the profile", perms)
            assert "user:alice" in perms.replace("\\:", ":") and "org.freedesktop.NetworkManager.magrathea" in perms, perms
            laptop.wait_until_succeeds(f"nmcli -g GENERAL.STATE connection show {profile} | grep -q activated", timeout=60)
            laptop.sleep(3)
            show("the overlay with the profile", overlay()[1])
            same_overlay(reference)

        with subtest("bob does not see the profile"):
            out = laptop.succeed("runuser -u bob -- nmcli -g NAME connection show")
            assert "Magrathea" not in out, out

        with subtest("alice disconnects in NetworkManager: the agent disconnects, the tray does not undo it"):
            rc, out = laptop.execute(in_session(f"nmcli connection down {profile}") + " 2>&1")
            show(f"nmcli down rc={rc}", out)
            assert rc == 0 and "successfully" in out, out
            laptop.wait_until_fails("systemctl is-active magrathea-nebula", timeout=60)
            laptop.succeed("test -s /var/lib/magrathea/disconnected")
            laptop.sleep(20)
            assert nm_state() == "inactive", nm_state()
            laptop.fail("systemctl is-active magrathea-nebula")

        with subtest("alice connects in NetworkManager: the agent connects"):
            rc, out = laptop.execute(in_session(f"nmcli connection up {profile}") + " 2>&1")
            show(f"nmcli up rc={rc}", out)
            assert rc == 0 and "successfully" in out, out
            laptop.wait_until_succeeds("systemctl is-active magrathea-nebula", timeout=90)
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)
            assert nm_state() == "activated", nm_state()
            same_overlay(reference)

        with subtest("the CLI disconnects and connects: the profile follows"):
            laptop.succeed(as_alice("magrathea disconnect"))
            laptop.wait_until_succeeds(f"test \"$(nmcli -g GENERAL.STATE connection show {profile})\" = \"\"", timeout=60)
            laptop.succeed(as_alice("magrathea connect"))
            laptop.wait_until_succeeds("systemctl is-active magrathea-nebula", timeout=90)
            laptop.wait_until_succeeds(f"nmcli -g GENERAL.STATE connection show {profile} | grep -q activated", timeout=90)

        with subtest("ADR-0084: NetworkManager deactivates the profile itself (networking off, as a sleep): no switch"):
            laptop.succeed("nmcli networking off")
            # The tray may activate the profile again at once (the tunnel stays up): wait for the plugin, not for a state.
            laptop.wait_until_succeeds("journalctl --no-pager | grep -q 'the agent stays connected: NetworkManager deactivates'", timeout=60)
            show("the plugin after networking off", laptop.succeed("journalctl --no-pager | grep 'the agent stays connected'"))
            laptop.sleep(5)
            laptop.fail("test -e /var/lib/magrathea/disconnected")
            laptop.succeed("systemctl is-active magrathea-nebula")
            show("mg0 after networking off", laptop.succeed("ip addr show dev mg0; ip -4 route show dev mg0 || true"))
            laptop.succeed("nmcli networking on")
            # The tray activates the profile again: the tunnel is up (ADR-0072).
            laptop.wait_until_succeeds(f"nmcli -g GENERAL.STATE connection show {profile} | grep -q activated", timeout=120)
            show("mg0 after networking on", laptop.succeed("ip addr show dev mg0; ip -4 route show dev mg0; nmcli device status || true"))
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)

        with subtest("ADR-0084: vpn.data disconnect=ignore: a disconnect in NetworkManager does not switch the agent"):
            # The choice of the page Desktop: tray.json of alice; the tray writes it into the profile.
            laptop.succeed("runuser -u alice -- sh -c 'mkdir -p ~/.config/magrathea && "
                           "echo {\\\"nm_disconnect\\\":\\\"ignore\\\"} > ~/.config/magrathea/tray.json'")
            laptop.succeed(f"{user} restart magrathea-tray.service")
            laptop.wait_until_succeeds(f"nmcli -g vpn.data connection show {profile} | grep -q 'disconnect = ignore'", timeout=60)
            show("vpn.data", laptop.succeed(f"nmcli -g vpn.data connection show {profile}"))
            rc, out = laptop.execute(in_session(f"nmcli connection down {profile}") + " 2>&1")
            show(f"nmcli down (ignore) rc={rc}", out)
            assert rc == 0, out
            laptop.sleep(5)
            laptop.fail("test -e /var/lib/magrathea/disconnected")
            laptop.succeed("systemctl is-active magrathea-nebula")
            laptop.wait_until_succeeds(f"nmcli -g GENERAL.STATE connection show {profile} | grep -q activated", timeout=120)
            laptop.succeed("runuser -u alice -- sh -c 'echo {} > ~/.config/magrathea/tray.json'")
            laptop.succeed(f"{user} restart magrathea-tray.service")
            laptop.wait_until_fails(f"nmcli -g vpn.data connection show {profile} | grep -q disconnect", timeout=60)

        with subtest("S-132: a profile of another user, and a profile without one user, do not switch"):
            # The plugin has one connection at a time: alice disconnects first. root can activate each profile; the
            # plugin switches only for the one user of the profile, and the agent checks that user (bob is not in
            # magrathea-users and did not join): Nebula stays stopped.
            rc, out = laptop.execute(in_session(f"nmcli connection down {profile}") + " 2>&1")
            assert rc == 0 and "successfully" in out, out
            laptop.wait_until_fails("systemctl is-active magrathea-nebula", timeout=60)
            for name, perms in (("bob-own", "user:bob"), ("nobody", "")):
                laptop.succeed(
                    f"nmcli connection add type vpn con-name {name} ifname '*' "
                    "vpn-type org.freedesktop.NetworkManager.magrathea vpn.data 'network=home' "
                    f"connection.autoconnect no connection.permissions '{perms}'"
                )
                rc, out = laptop.execute(f"timeout 60 nmcli --wait 40 connection up {name} 2>&1")
                show(f"nmcli up {name} rc={rc}", out)
                laptop.sleep(3)
                laptop.fail("systemctl is-active magrathea-nebula")
                laptop.succeed(f"nmcli connection delete {name}")
            out = laptop.succeed("journalctl --no-pager | grep -E 'Connect refused|may not switch' || true")
            show("the refusals", out)
            assert "Connect refused" in out and "bob may not switch" in out, out
            rc, out = laptop.execute(in_session(f"nmcli connection up {profile}") + " 2>&1")
            assert rc == 0 and "successfully" in out, out
            laptop.wait_until_succeeds("systemctl is-active magrathea-nebula", timeout=90)

        with subtest("always on: a disconnect in NetworkManager is refused; the tray activates the profile again"):
            secret = "/home/alice/totp.secret"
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
            used = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            code = used
            while code == used:
                laptop.sleep(5)
                code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
            laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes setting set -network -rule locked "
                                                "connection.user_disconnect deny"), timeout=180)
            laptop.wait_until_succeeds(as_alice("magrathea settings") + " | grep 'connection.user_disconnect' | grep -q deny",
                                       timeout=180)
            rc, out = laptop.execute(in_session(f"nmcli connection down {profile}") + " 2>&1")
            show(f"nmcli down (deny) rc={rc}", out)
            laptop.sleep(3)
            laptop.succeed("systemctl is-active magrathea-nebula")
            laptop.wait_until_succeeds(f"nmcli -g GENERAL.STATE connection show {profile} | grep -q activated", timeout=90)
            laptop.wait_until_succeeds("grep -q 'stays connected' /tmp/tray.json", timeout=30)
            laptop.succeed("systemctl is-active magrathea-nebula")

        with subtest("plan 68: the network access ends at a disconnect (connection.end_session): login failed; a login"):
            # A confirmation limit of 1 hour on a group of alice, and connection.end_session: a disconnect in
            # NetworkManager ends the network access. The plugin then reports a failed login (USE-12), the tray gives
            # the notification, and after the login on the device the tray activates the profile again.
            last_login = [0.0]

            def login():
                global code
                # S-548: the agent takes at most one RenewNow of the socket in 30 seconds; a second login inside
                # this window does not renew, so the test waits for its end.
                wait = last_login[0] + 31 - time.monotonic()
                if wait > 0:
                    laptop.sleep(int(wait) + 1)
                old = code
                while code == old:
                    laptop.sleep(5)
                    code = laptop.succeed(f"oathtool --totp -b $(cat {secret})").strip()
                out = laptop.succeed(f"echo {code} | " + as_alice("magrathea login -password-file /tmp/pass"))
                last_login[0] = time.monotonic()
                show("login", out)
                return out

            login()
            laptop.wait_until_succeeds(as_alice("magrathea admin -yes setting clear -network "
                                                "connection.user_disconnect"), timeout=180)
            laptop.succeed(as_alice("magrathea admin -yes setting set -network connection.end_session on"))
            laptop.succeed(as_alice("magrathea admin -yes group create staff"))
            laptop.succeed(as_alice("magrathea admin -yes group members staff alice"))
            show("group idle", laptop.succeed(as_alice("magrathea admin -yes group idle staff -confirm 1h") + " 2>&1"))
            out = login()
            assert "The network access is renewed." in out, out
            laptop.wait_until_succeeds("grep -q 'confirm_limit_ms.: 3600000' /var/lib/magrathea/agent.json", timeout=60)
            laptop.wait_until_succeeds(as_alice("magrathea settings") + " | grep connection.end_session | grep -q on",
                                       timeout=120)
            laptop.wait_until_succeeds(as_alice("magrathea settings") + " | grep connection.user_disconnect | grep -q allow",
                                       timeout=120)
            laptop.wait_until_succeeds(f"nmcli -g GENERAL.STATE connection show {profile} | grep -q activated", timeout=120)
            rc, out = laptop.execute(in_session(f"nmcli connection down {profile}") + " 2>&1")
            show(f"nmcli down (end_session) rc={rc}", out)
            assert rc == 0, out
            laptop.wait_until_succeeds("test -e /var/lib/magrathea/access-ended", timeout=60)
            laptop.succeed("test ! -e /var/lib/magrathea/current/operational.crt")
            rc, out = laptop.execute(in_session(f"timeout 90 nmcli --wait 60 connection up {profile}") + " 2>&1")
            show(f"nmcli up after the end rc={rc}", out)
            assert rc != 0, out
            show("the plugin", laptop.succeed("journalctl --no-pager | grep 'network access of this device ended' || true"))
            laptop.succeed("journalctl --no-pager | grep -q 'the network access of this device ended: log in on it'")
            assert nm_state() != "activated", nm_state()
            status = laptop.succeed(as_alice("magrathea status"))
            show("status", status)
            # The text after the failure in NetworkManager: the agent can be connected or not.
            assert "Network access ended at the disconnect." in status, status
            laptop.wait_until_succeeds("grep -q 'Magrathea: network access' /tmp/tray.json", timeout=60)
            show("tray.json", laptop.succeed("cat /tmp/tray.json"))
            laptop.sleep(20)
            assert nm_state() != "activated", nm_state()  # the tray does not activate it while the access ended
            out = login()
            assert "The network access is renewed." in out, out
            laptop.succeed("test ! -e /var/lib/magrathea/access-ended")
            laptop.wait_until_succeeds(f"nmcli -g GENERAL.STATE connection show {profile} | grep -q activated", timeout=120)
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)

        with subtest("Forget network: the tray removes the profile"):
            laptop.succeed(as_alice("magrathea forget -network home"))
            laptop.wait_until_fails(f"nmcli connection show {profile}", timeout=90)
    except Exception:
        diagnose()
        raise
  '';
}
