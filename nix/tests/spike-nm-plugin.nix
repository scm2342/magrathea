# Spike nm-plugin (release 0.36, plan 42 §3.2 step f; plans/spikes/nm-plugin.md). Not part of check:
# `vm-test spike-nm-plugin`. One host with NetworkManager, systemd-resolved and a Nebula lighthouse (the unit nebula-a,
# the tun device mg0 with 10.87.0.1/16 and the link DNS of the agent). A VPN plugin (spikes/nmplugin/plugin.py) is only
# the switch: Connect starts nebula-a, Disconnect stops it. The test compares the configurations that the plugin
# reports, and prints what NetworkManager does with mg0:
#   Q1 a mode activates and NetworkManager does not change mg0 (addresses, routes, MTU, the link DNS);
#   Q2 the state when the agent connects or disconnects without NetworkManager, a refused disconnect, a crash of the
#      plugin.
# Question 3 (the menus of GNOME and KDE) is a test by hand.
{ nebula }:
let
  conf = builtins.toJSON {
    pki = {
      ca = "/var/lib/nt/ca.crt";
      cert = "/var/lib/nt/a.crt";
      key = "/var/lib/nt/a.key";
    };
    listen = {
      host = "0.0.0.0";
      port = 4242;
    };
    tun.dev = "mg0";
    lighthouse.am_lighthouse = true;
    firewall = {
      outbound = [
        {
          port = "any";
          proto = "any";
          host = "any";
        }
      ];
      inbound = [ ];
    };
  };
in
{
  name = "spike-nm-plugin";

  nodes.machine =
    { pkgs, lib, ... }:
    let
      py = pkgs.python3.withPackages (ps: [
        ps.dbus-python
        ps.pygobject3
      ]);
      plugin = pkgs.runCommand "nm-magrathea-spike" { passthru.networkManagerPlugin = "VPN/nm-magrathea-service.name"; } ''
        mkdir -p $out/bin $out/lib/NetworkManager/VPN $out/share/dbus-1/system.d
        {
          echo "#!${py}/bin/python3"
          echo "import os; os.environ['PATH'] = '${lib.makeBinPath [ pkgs.iproute2 pkgs.systemd ]}'"
          tail -n +2 ${../../spikes/nmplugin/plugin.py}
        } > $out/bin/nm-magrathea-service
        chmod +x $out/bin/nm-magrathea-service
        cat > $out/lib/NetworkManager/VPN/nm-magrathea-service.name <<EOF
        [VPN Connection]
        name=magrathea
        service=org.freedesktop.NetworkManager.magrathea
        program=$out/bin/nm-magrathea-service
        supports-multiple-connections=false
        EOF
        cat > $out/share/dbus-1/system.d/nm-magrathea-service.conf <<EOF
        <!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
          "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
        <busconfig>
          <policy user="root">
            <allow own_prefix="org.freedesktop.NetworkManager.magrathea"/>
            <allow send_destination="org.freedesktop.NetworkManager.magrathea"/>
          </policy>
          <policy context="default">
            <deny own_prefix="org.freedesktop.NetworkManager.magrathea"/>
            <deny send_destination="org.freedesktop.NetworkManager.magrathea"/>
          </policy>
        </busconfig>
        EOF
      '';
    in
    {
      networking.networkmanager.enable = true;
      networking.networkmanager.plugins = [ plugin ];
      services.dbus.packages = [ plugin ];
      services.resolved.enable = true;
      environment.systemPackages = [
        nebula
        pkgs.jq
      ];
      environment.etc."nt/a.yml".text = conf;
      systemd.tmpfiles.rules = [ "d /run/spike-nm 0755 root root -" ];
      # The tunnel of the agent: Nebula and the link DNS (plan 21). Only the switch starts and stops it.
      systemd.services.nebula-a = {
        serviceConfig = {
          ExecStart = "${nebula}/bin/nebula -config /etc/nt/a.yml";
          ExecStartPost = [
            "${pkgs.bash}/bin/bash -c 'for i in $(seq 50); do ip link show mg0 && break; sleep 0.1; done'"
            "${pkgs.systemd}/bin/resolvectl dns mg0 10.87.0.1"
            "${pkgs.systemd}/bin/resolvectl domain mg0 ~home.internal"
          ];
        };
        path = [ pkgs.iproute2 ];
      };
      systemd.services.NetworkManager.environment.NM_VPN_DEBUG = "1";
      environment.etc."NetworkManager/conf.d/90-spike.conf".text = ''
        [logging]
        level=DEBUG
        domains=VPN,VPN_PLUGIN,DEVICE,CORE,DNS,IP4,IP6
      '';
    };

  testScript = ''
    import difflib
    import re
    results = {}

    def show(title, text):
        print(f"===== {title} =====\n{text}\n=====")

    def snapshot():
        cmd = (
            "ip -d link show mg0; ip -4 addr show dev mg0; ip -6 addr show dev mg0; "
            "ip route show table all dev mg0; ip -6 route show table all dev mg0; "
            "resolvectl status mg0; echo '-- main tables'; ip route show table main; ip -6 route show table main; "
            "ip rule; resolvectl dns; resolvectl domain; nmcli -f GENERAL.DEVICE,GENERAL.STATE,GENERAL.CONNECTION device show mg0"
        )
        rc, out = machine.execute(cmd + " 2>&1")
        return out

    def norm(s):
        # Without the counters and the times that change on their own.
        keep = []
        for line in s.splitlines():
            if "valid_lft" in line or "Current DNS Server" in line:
                continue
            # The index of mg0 changes with each start of Nebula.
            line = re.sub(r"^\d+: ", "", line.strip())
            keep.append(re.sub(r"^Link \d+ ", "Link ", line))
        return "\n".join(keep)

    def con_state():
        rc, out = machine.execute("nmcli -g GENERAL.STATE connection show magrathea 2>&1")
        return out.strip() or "inactive"

    def nebula_active():
        return machine.execute("systemctl is-active --quiet nebula-a")[0] == 0

    def nebula_since():
        return machine.succeed("systemctl show -P ActiveEnterTimestampMonotonic nebula-a").strip()

    def plugin_log():
        rc, out = machine.execute("cat /run/spike-nm/log")
        machine.execute("rm -f /run/spike-nm/log")
        return out

    def nm_log(since):
        rc, out = machine.execute(
            f"journalctl -u NetworkManager -o cat --no-pager --since '@{since}' | "
            "grep -iE 'vpn|mg0|magrathea' | grep -v pending_action | tail -n 60"
        )
        return out

    def now():
        return machine.succeed("date +%s").strip()

    def set_mode(m):
        machine.succeed(f"echo {m} > /run/spike-nm/mode")

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("NetworkManager.service")
    machine.wait_for_unit("systemd-resolved.service")

    with subtest("setup: the certificates, the profile"):
        machine.succeed("mkdir -p /var/lib/nt && cd /var/lib/nt && nebula-cert ca -name ca -out-crt ca.crt -out-key ca.key")
        machine.succeed("cd /var/lib/nt && nebula-cert sign -ca-crt ca.crt -ca-key ca.key -name a -networks 10.87.0.1/16")
        show("nmcli general", machine.succeed("nmcli general; nmcli device; ls -l /etc/NetworkManager/VPN"))
        rc, out = machine.execute(
            "nmcli connection add type vpn con-name magrathea ifname '*' "
            "vpn-type org.freedesktop.NetworkManager.magrathea vpn.data 'network=home' "
            "connection.autoconnect no 2>&1"
        )
        results["profile with nmcli (no editor plugin)"] = rc == 0
        show("nmcli connection add", out)
        if rc != 0:
            machine.succeed(
                "printf '[connection]\\nid=magrathea\\ntype=vpn\\nautoconnect=false\\n\\n"
                "[vpn]\\nservice-type=org.freedesktop.NetworkManager.magrathea\\nnetwork=home\\n\\n"
                "[ipv4]\\nmethod=auto\\n\\n[ipv6]\\nmethod=auto\\n' "
                "> /etc/NetworkManager/system-connections/magrathea.nmconnection && "
                "chmod 600 /etc/NetworkManager/system-connections/magrathea.nmconnection && nmcli connection reload"
            )
        show("profile", machine.succeed("nmcli connection show magrathea"))

    # The reference: mg0 with Nebula alone, without NetworkManager.
    with subtest("reference: Nebula without NetworkManager"):
        machine.succeed("systemctl start nebula-a")
        machine.sleep(3)
        reference = snapshot()
        show("reference mg0", reference)
        machine.succeed("systemctl stop nebula-a")

    working = []
    activated = []
    modes = [
        "none",
        "none-gw 192.168.1.1",
        "noaddr 192.168.1.1",
        "tundev-nogw",
        "tundev 192.168.1.1",
        # The gateway: Nebula has no single one. Which value gives no route outside of mg0?
        "none-gw 127.0.0.1",
        "none-gw 10.87.0.1",
        "none-gw 10.87.0.2",
        "noaddr 10.87.0.1",
    ]
    for m in modes:
        with subtest(f"Q1 mode {m}"):
            set_mode(m)
            t = now()
            rc, out = machine.execute("timeout 40 nmcli --wait 30 connection up magrathea 2>&1")
            machine.sleep(4)
            state = con_state()
            snap = snapshot()
            same = norm(snap) == norm(reference) if nebula_active() else False
            show(f"{m}: nmcli up rc={rc}", out)
            show(f"{m}: state", state)
            show(f"{m}: mg0", snap)
            show(f"{m}: plugin", plugin_log())
            show(f"{m}: NetworkManager", nm_log(t))
            if nebula_active() and not same:
                diff = difflib.unified_diff(norm(reference).splitlines(), norm(snap).splitlines(), lineterm="")
                show(f"{m}: the difference to the reference", "\n".join(diff))
            rc3, out3 = machine.execute("timeout 40 nmcli connection down magrathea 2>&1")
            machine.sleep(3)
            show(f"{m}: down rc={rc3}", out3 + "\n" + plugin_log())
            results[f"Q1 {m}: activated"] = state == "activated"
            results[f"Q1 {m}: mg0 unchanged"] = same
            results[f"Q1 {m}: Nebula stopped after down"] = not nebula_active()
            if state == "activated":
                activated.append(m)
            if state == "activated" and same:
                working.append(m)
            machine.execute("systemctl stop nebula-a")

    best = (working or activated or ["none"])[0]
    results["Q1 the modes that activate"] = activated
    results["Q1 the modes that activate without a change of mg0 and the routes"] = working
    results["Q2 mode"] = best
    set_mode(best)

    with subtest(f"Q2a the agent connects without NetworkManager (mode {best})"):
        machine.succeed("systemctl start nebula-a")
        machine.sleep(2)
        results["Q2a profile state after an outside connect"] = con_state()
        since = nebula_since()
        # The agent then activates the profile itself (D-Bus ActivateConnection, here nmcli).
        t = now()
        rc, out = machine.execute("timeout 40 nmcli --wait 30 connection up magrathea 2>&1")
        machine.sleep(3)
        results["Q2a activate after the outside connect"] = con_state()
        results["Q2a Nebula not restarted"] = nebula_since() == since
        show("Q2a", out + "\n" + plugin_log() + "\n" + nm_log(t))

    with subtest("Q2b the agent disconnects without NetworkManager"):
        t = now()
        machine.succeed("systemctl stop nebula-a")
        machine.sleep(6)
        results["Q2b profile state after an outside disconnect"] = con_state()
        machine.sleep(10)
        results["Q2b state 10 s later (no reconnect)"] = con_state()
        results["Q2b Nebula still stopped"] = not nebula_active()
        show("Q2b", plugin_log() + "\n" + nm_log(t))

    with subtest("Q2c a refused disconnect (the admin setting deny)"):
        set_mode("deny " + (best.split() + ["192.168.1.1"])[1])
        machine.execute("timeout 40 nmcli --wait 30 connection up magrathea 2>&1")
        machine.sleep(3)
        t = now()
        rc, out = machine.execute("timeout 40 nmcli connection down magrathea 2>&1")
        machine.sleep(4)
        results["Q2c nmcli down rc"] = rc
        results["Q2c profile state after the refusal"] = con_state()
        results["Q2c Nebula still active"] = nebula_active()
        show("Q2c", out + "\n" + plugin_log() + "\n" + nm_log(t))
        machine.execute("pkill -f nm-magrathea-service; systemctl stop nebula-a")
        machine.sleep(3)

    with subtest("Q2d a crash of the plugin"):
        set_mode(best)
        machine.execute("timeout 40 nmcli --wait 30 connection up magrathea 2>&1")
        machine.sleep(3)
        t = now()
        machine.execute("pkill -9 -f nm-magrathea-service")
        machine.sleep(6)
        results["Q2d profile state after the crash"] = con_state()
        results["Q2d Nebula still active (the agent owns it)"] = nebula_active()
        results["Q2d mg0 after the crash unchanged"] = norm(snapshot()) == norm(reference)
        show("Q2d", plugin_log() + "\n" + nm_log(t) + "\n" + snapshot())
        machine.execute("systemctl stop nebula-a")

    with subtest("results"):
        print("SPIKE RESULTS")
        for k, v in results.items():
            print(f"  {k}: {v}")
  '';
}
