#!/usr/bin/env python3
# Spike nm-plugin (plan 42 §3.2; plans/spikes/nm-plugin.md). A NetworkManager VPN plugin that is only a switch:
# Connect starts the unit nebula-a (the switch of the agent, ADR-0066), Disconnect stops it. The plugin reports
# the configuration of the mode in /run/spike-nm/mode; the VM test compares the variants. Throwaway code: the real
# plugin is Go (godbus) in `magrathea nm-plugin`.
import struct
import socket
import subprocess
import sys

import dbus
import dbus.service
import dbus.mainloop.glib
from gi.repository import GLib

NAME = "org.freedesktop.NetworkManager.magrathea"
PATH = "/org/freedesktop/NetworkManager/VPN/Plugin"
IFACE = "org.freedesktop.NetworkManager.VPN.Plugin"
UNIT = "nebula-a.service"
# NMVpnServiceState
INIT, SHUTDOWN, STARTING, STARTED, STOPPING, STOPPED = 1, 2, 3, 4, 5, 6
# NMVpnPluginFailure
FAILURE_CONNECT_FAILED = 1


def log(*parts):
    line = " ".join(str(p) for p in parts)
    print("spike-plugin:", line, file=sys.stderr, flush=True)
    with open("/run/spike-nm/log", "a") as f:
        f.write(line + "\n")


def mode():
    try:
        with open("/run/spike-nm/mode") as f:
            return f.read().strip()
    except OSError:
        return "none"


def ip4(addr):
    # NetworkManager takes an IPv4 address as uint32 in network byte order.
    return dbus.UInt32(struct.unpack("=I", socket.inet_aton(addr))[0])


def unit_active():
    return subprocess.run(["systemctl", "is-active", "--quiet", UNIT]).returncode == 0


class Plugin(dbus.service.Object):
    def __init__(self, bus, loop):
        super().__init__(bus, PATH)
        self.loop = loop
        self.state = INIT
        self.watch = None

    def set_state(self, state):
        self.state = state
        log("state", state)
        self.StateChanged(dbus.UInt32(state))

    # The methods that NetworkManager calls.

    @dbus.service.method(IFACE, in_signature="a{sa{sv}}")
    def Connect(self, connection):
        vpn = connection.get("vpn", {})
        log("Connect", "mode", mode(), "data", dict(vpn.get("data", {})))
        GLib.idle_add(self.start)

    @dbus.service.method(IFACE, in_signature="a{sa{sv}}a{sv}")
    def ConnectInteractive(self, connection, details):
        log("ConnectInteractive")
        self.Connect(connection)

    @dbus.service.method(IFACE, in_signature="a{sa{sv}}", out_signature="s")
    def NeedSecrets(self, settings):
        log("NeedSecrets")
        return ""  # no secrets: the plugin has no key and no password

    @dbus.service.method(IFACE)
    def Disconnect(self):
        log("Disconnect", "mode", mode())
        if mode().split()[0] == "deny":
            # The admin setting connection.user_disconnect = deny (ADR-0066): the agent refuses the switch.
            raise dbus.exceptions.DBusException(
                "the admin of the network does not permit a disconnect",
                name="org.freedesktop.NetworkManager.VPN.Error.StopFailed",
            )
        self.set_state(STOPPING)
        if self.watch:
            GLib.source_remove(self.watch)
            self.watch = None
        subprocess.run(["systemctl", "stop", UNIT])
        self.set_state(STOPPED)
        GLib.timeout_add(500, self.loop.quit)

    @dbus.service.method(IFACE, in_signature="a{sv}")
    def SetConfig(self, config):
        self.Config(config)

    @dbus.service.method(IFACE, in_signature="a{sv}")
    def SetIp4Config(self, config):
        self.Ip4Config(config)

    @dbus.service.method(IFACE, in_signature="a{sv}")
    def SetIp6Config(self, config):
        self.Ip6Config(config)

    @dbus.service.method(IFACE, in_signature="s")
    def SetFailure(self, reason):
        log("SetFailure", reason)

    @dbus.service.method(IFACE, in_signature="a{sa{sv}}")
    def NewSecrets(self, connection):
        log("NewSecrets")

    # The signals of the plugin.

    @dbus.service.signal(IFACE, signature="u")
    def StateChanged(self, state):
        pass

    @dbus.service.signal(IFACE, signature="a{sv}")
    def Config(self, config):
        pass

    @dbus.service.signal(IFACE, signature="a{sv}")
    def Ip4Config(self, config):
        pass

    @dbus.service.signal(IFACE, signature="a{sv}")
    def Ip6Config(self, config):
        pass

    @dbus.service.signal(IFACE, signature="u")
    def Failure(self, reason):
        pass

    @dbus.service.signal(IFACE, signature="s")
    def LoginBanner(self, banner):
        pass

    @dbus.service.signal(IFACE, signature="sas")
    def SecretsRequired(self, message, secrets):
        pass

    # The property State.

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        if prop == "State":
            return dbus.UInt32(self.state)
        raise dbus.exceptions.DBusException("no property " + prop)

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        return {"State": dbus.UInt32(self.state)}

    # The switch and the configuration.

    def start(self):
        # The mode file: "<mode> [<gateway>]".
        parts = mode().split()
        m = parts[0]
        gwip = parts[1] if len(parts) > 1 else "192.168.1.1"
        self.set_state(STARTING)
        was = unit_active()
        log("nebula active before Connect:", was)
        if not was:
            subprocess.run(["systemctl", "start", UNIT], check=True)
        for _ in range(100):
            if subprocess.run(["ip", "link", "show", "mg0"], capture_output=True).returncode == 0:
                break
            GLib.usleep(100000)
        config = {}
        gw = {"gateway": ip4(gwip)}
        if m == "none":
            config = {"has-ip4": False, "has-ip6": False}
        elif m in ("none-gw", "deny"):
            config = {"has-ip4": False, "has-ip6": False, **gw}
        elif m in ("tundev", "tundev-nogw"):
            config = {"tundev": "mg0", "has-ip4": True, "has-ip6": False}
            if m == "tundev":
                config.update(gw)
        elif m == "noaddr":
            config = {"has-ip4": True, "has-ip6": False, **gw}
        log("Config", config)
        self.Config(dbus.Dictionary(config, signature="sv"))
        if m in ("tundev", "tundev-nogw"):
            c4 = {"address": ip4("10.87.0.1"), "prefix": dbus.UInt32(16), "never-default": True}
            log("Ip4Config", c4)
            self.Ip4Config(dbus.Dictionary(c4, signature="sv"))
        elif m == "noaddr":
            c4 = {"never-default": True}
            log("Ip4Config", c4)
            self.Ip4Config(dbus.Dictionary(c4, signature="sv"))
        self.set_state(STARTED)
        # Q2: the agent can stop Nebula without NetworkManager (the CLI, the tray). The plugin sees it.
        self.watch = GLib.timeout_add(1000, self.check)
        return False

    def check(self):
        if self.state == STARTED and not unit_active():
            log("nebula stopped outside of NetworkManager")
            self.watch = None
            self.Failure(dbus.UInt32(FAILURE_CONNECT_FAILED))
            self.set_state(STOPPED)
            GLib.timeout_add(500, self.loop.quit)
            return False
        return True


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    name = NAME
    # NetworkManager gives --bus-name when the plugin supports more connections.
    if "--bus-name" in sys.argv:
        name = sys.argv[sys.argv.index("--bus-name") + 1]
    loop = GLib.MainLoop()
    Plugin(bus, loop)
    _keep = dbus.service.BusName(name, bus)
    log("started as", name, "args", sys.argv[1:])
    loop.run()
    log("exit")


if __name__ == "__main__":
    main()
