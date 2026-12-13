# Release 0.29 (plan 37, ADR-0061): magrathea tray. A fake desktop (tray-desktop.py: a StatusNotifierWatcher and a
# notification server on a session bus of alice) records the registration of the icon and the notifications; the
# test reads the properties and the menu of the icon through D-Bus (tray-query.py). The icon follows the status of
# the device (WatchStatus): Nebula stops, the icon needs attention, a notification after the grace of 60 s; a menu
# item reconnects the tunnels; a click on a notification opens the web GUI in the process of the tray.
{ magratheaModule, magrathea }:
let
  common = {
    imports = [ magratheaModule ];
    services.magrathea.package = magrathea;
  };
in
{
  name = "tray";

  nodes = {
    n1 = {
      imports = [ common ];
      services.magrathea.server.enable = true;
    };
    laptop =
      { pkgs, ... }:
      {
        imports = [ common ];
        services.magrathea.agent.enable = true;
        services.magrathea.agent.users = [ "alice" ];
        services.magrathea.agent.settingsUsers = [ "alice" ];
        services.magrathea.tray.enable = true; # the user unit: the test starts it in the user manager of alice
        users.users.alice.isNormalUser = true;
        environment.systemPackages = [
          pkgs.dbus
          (pkgs.python3.withPackages (ps: [
            ps.dbus-python
            ps.pygobject3
          ]))
        ];
        environment.etc."tray-desktop.py".source = ./tray-desktop.py;
        environment.etc."tray-query.py".source = ./tray-query.py;
      };
  };

  testScript = ''
    import json
    import re
    import shlex

    start_all()
    for m in (n1, laptop):
        m.wait_for_unit("multi-user.target")

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def diagnose():
        for unit in ("magrathea-agent", "magrathea-nebula", "tray-desktop"):
            _, out = laptop.execute(f"journalctl -u {unit} --no-pager | tail -n 40")
            show(f"laptop {unit}", out)
        _, out = laptop.execute("journalctl _SYSTEMD_USER_UNIT=magrathea-tray.service --no-pager | tail -n 40")
        show("laptop magrathea-tray (user unit)", out)
        _, out = laptop.execute("cat /tmp/tray.json")
        show("tray.json", out)

    env = "--uid=alice -p Environment=HOME=/home/alice -p Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus"

    def query(*args):
        return laptop.succeed("runuser -u alice -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus python3 /etc/tray-query.py "
                              + " ".join(args))

    def tray_pid():
        uid = laptop.succeed("id -u alice").strip()
        return laptop.succeed(f"runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/{uid} systemctl --user show "
                              "-p MainPID --value magrathea-tray.service").strip()

    def tray_ports():
        out = laptop.succeed(f"ss -ltnpH | grep 127.0.0.1 | grep 'pid={tray_pid()},' || true")
        return sorted(set(re.findall(r"127\.0\.0\.1:(\d+)", out)))

    def notes():
        return json.loads(laptop.succeed("cat /tmp/tray.json"))["notes"]

    found = re.search(r"inet (\S+)/", n1.succeed("ip -4 -o addr show dev eth1"))
    assert found is not None
    n1_ip = found.group(1)

    try:
        with subtest("setup: n1, the laptop of alice, a session bus with the fake desktop, the tray"):
            n1.succeed("magrathea-server-init -network home -owner alice -node-name n1 "
                       f"-endpoint {n1_ip} -cidr4 10.87.0.0/16 -no-offline-root")
            n1.wait_for_unit("magrathea-server.service")
            n1.wait_for_open_port(4242)
            data = n1.succeed("base64 -w0 /var/lib/magrathea-server/owner.mgjoin").strip()
            laptop.succeed(f"echo {data} | base64 -d > /tmp/owner.mgjoin && chmod 0644 /tmp/owner.mgjoin")
            # Plan 40 step e: the agent runs before the join (the mode "not joined"); the tray starts before the join.
            laptop.wait_for_file("/run/magrathea-agent/agent.sock")
            laptop.succeed(f"systemd-run {env} --unit tray-bus dbus-daemon --session --address=unix:path=/tmp/bus --nofork")
            laptop.wait_for_file("/tmp/bus")
            laptop.succeed(f"systemd-run {env} --unit tray-desktop python3 /etc/tray-desktop.py")
            laptop.wait_for_file("/tmp/tray.json")
            # D-08 (SR-2026-12-02, plan 38): the user unit of the NixOS module, in the user manager of alice (lingering:
            # no login), with the session bus of the test; the test does not start the graphical session.
            laptop.succeed("loginctl enable-linger alice")
            uid = laptop.succeed("id -u alice").strip()
            laptop.wait_for_unit(f"user@{uid}.service")
            user = f"runuser -u alice -- env XDG_RUNTIME_DIR=/run/user/{uid} systemctl --user"
            laptop.succeed(f"{user} set-environment DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus")
            laptop.succeed(f"{user} start magrathea-tray.service")
            show("the user unit", laptop.succeed(f"{user} status magrathea-tray.service --no-pager || true"))
            # "Open Magrathea" starts xdg-open: the PATH of the user unit (NixOS sets one) has it, and the browsers of
            # the system and of the user (a bug on a NixOS desktop: "xdg-open": executable file not found in $PATH).
            env_line = laptop.succeed(f"{user} show magrathea-tray.service -p Environment")
            show("the environment of the user unit", env_line)
            assert "xdg-utils" in env_line, env_line
            assert "/run/current-system/sw/bin" in env_line and "/etc/profiles/per-user/alice/bin" in env_line, env_line
            laptop.wait_until_succeeds("grep -q StatusNotifierItem /tmp/tray.json", timeout=60)

        with subtest("before the join: the tray offers Join a network; the web GUI joins the device (plan 40 step e)"):
            laptop.wait_until_succeeds("runuser -u alice -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus "
                                       "python3 /etc/tray-query.py menu | grep -q 'Join a network'", timeout=120)
            show("menu before the join", query("menu"))
            # The field test on a Mac: the tray starts its GUI with only the page "Join a network"; the join then
            # happens elsewhere (here: magrathea gui), and the GUI of the tray must not stay that one.
            item = next(i for i in json.loads(query("menu")) if i["label"].startswith("Join a network"))
            query("click", str(item["id"]))
            laptop.wait_until_succeeds(f"ss -ltnpH | grep 127.0.0.1 | grep -q 'pid={tray_pid()},'", timeout=30)
            before_port = tray_ports()
            show("the GUI of the tray before the join", str(before_port))
            laptop.succeed("runuser -u alice -- setsid magrathea gui -no-browser > /tmp/gui.out 2>&1 < /dev/null &")
            laptop.wait_until_succeeds("grep -q 'http://localhost' /tmp/gui.out", timeout=60)
            link = re.search(r"(http://localhost:(\d+)(/s/[^#\s]+)#(\S+))", laptop.succeed("cat /tmp/gui.out"))
            assert link is not None, laptop.succeed("cat /tmp/gui.out")
            origin, prefix, secret = f"http://localhost:{link.group(2)}", link.group(3), link.group(4)
            curl = f"curl -s -b /tmp/jar -c /tmp/jar -H 'Origin: {origin}' "
            laptop.succeed(curl + f"-o /dev/null -w '%{{http_code}}' -d secret={secret} {origin}{prefix}auth | grep -q 204")
            mgj = laptop.succeed("cat /tmp/owner.mgjoin").strip()
            done = False
            for _ in range(12):
                page = laptop.succeed(curl + f"{origin}{prefix}join")
                if "Done." in page:
                    done = True
                    break
                q = re.search(r'name="question" value="(\d+)"', page)
                if q is None:
                    laptop.sleep(2)
                    continue
                if "Scan the QR code" in page:
                    answer = mgj
                elif "The name of this device" in page:
                    answer = "laptop"
                elif "Join this network?" in page:
                    assert "Fingerprint:" in page and "from your invitation" in page, page
                    answer = "yes"
                else:
                    raise Exception("an unexpected question:\n" + page)
                laptop.succeed(curl + f"-o /dev/null --data-urlencode question={q.group(1)} "
                               f"--data-urlencode answer={shlex.quote(answer)} {origin}{prefix}join")
            assert done, page
            show("the result", page)
            laptop.wait_until_succeeds("curl -skf -o /dev/null https://10.87.0.1:4242/healthz", timeout=120)

        with subtest("the icon: connected, the state in words, the pixmaps, the menu"):
            laptop.wait_until_succeeds("runuser -u alice -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus "
                                       "python3 /etc/tray-query.py props | grep -q 'Magrathea: Connected'", timeout=120)
            props = json.loads(query("props"))
            show("props", json.dumps(props, indent=2))
            assert props["status"] == "Active", props
            assert [p[0] for p in props["pixmaps"]] == [22, 32, 48, 64], props
            menu = json.loads(query("menu"))
            show("menu", json.dumps(menu, indent=2))
            labels = [i["label"] for i in menu]
            assert "Open Magrathea" in labels and "Reconnect all tunnels" in labels and "Quit the tray" in labels, labels

        with subtest("after a join elsewhere, the tray opens the GUI of the joined device, not the join page"):
            item = next(i for i in json.loads(query("menu")) if i["label"] == "Open Magrathea")
            query("click", str(item["id"]))
            laptop.wait_until_succeeds(f"ss -ltnpH | grep 127.0.0.1 | grep 'pid={tray_pid()},' | grep -qv ':{before_port[0]} '",
                                       timeout=30)
            after_port = tray_ports()
            show("the GUI of the tray after the join", str(after_port))
            assert before_port[0] not in after_port, (before_port, after_port)

        with subtest("a menu item: reconnect all tunnels gives a notification"):
            item = next(i for i in json.loads(query("menu")) if i["label"] == "Reconnect all tunnels")
            query("click", str(item["id"]))
            laptop.wait_until_succeeds("grep -q 'Magrathea: reconnect' /tmp/tray.json", timeout=30)
            show("notes", json.dumps(notes(), indent=2))

        with subtest("Nebula stops: the icon needs attention at once, the notification after the grace of 60 s"):
            laptop.succeed("systemctl stop magrathea-nebula.path magrathea-nebula.service")
            laptop.wait_until_succeeds("runuser -u alice -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus "
                                       "python3 /etc/tray-query.py props | grep -q NeedsAttention", timeout=30)
            show("props (stopped)", query("props"))
            laptop.wait_until_succeeds("grep -q 'Not connected' /tmp/tray.json", timeout=150)
            laptop.succeed("systemctl start magrathea-nebula.service magrathea-nebula.path")
            laptop.wait_until_succeeds("grep -q 'connected again' /tmp/tray.json", timeout=180)
            show("notes", json.dumps(notes(), indent=2))

        with subtest("a click on a notification opens the web GUI in the process of the tray"):
            nid = notes()[-1]["id"]
            query("notify-click", str(nid))
            laptop.wait_until_succeeds("ss -ltnp | grep 127.0.0.1 | grep -q magrathea", timeout=30)
            show("listeners", laptop.succeed("ss -ltnp"))
            assert "Open" in notes()[-1]["actions"], notes()
    except Exception:
        diagnose()
        raise
  '';
}
