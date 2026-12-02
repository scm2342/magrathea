"""A fake desktop for the VM test tray (release 0.29, plan 37): a StatusNotifierWatcher and a notification server on
the session bus. It writes what it gets into /tmp/tray.json; the method Click of the notification server sends
ActionInvoked (a click on a notification)."""

import json
import os

import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

LOG = "/tmp/tray.json"
state = {"items": [], "notes": []}


def save():
    with open(LOG + ".tmp", "w") as f:
        json.dump(state, f)
    os.replace(LOG + ".tmp", LOG)


class Watcher(dbus.service.Object):
    @dbus.service.method("org.kde.StatusNotifierWatcher", in_signature="s", sender_keyword="sender")
    def RegisterStatusNotifierItem(self, service, sender=None):
        state["items"].append({"service": service, "sender": sender})
        save()


class Notifications(dbus.service.Object):
    @dbus.service.method("org.freedesktop.Notifications", in_signature="susssasa{sv}i", out_signature="u")
    def Notify(self, app, replaces, icon, summary, body, actions, hints, timeout):
        nid = len(state["notes"]) + 1
        state["notes"].append({"id": nid, "summary": str(summary), "body": str(body), "actions": [str(a) for a in actions]})
        save()
        return dbus.UInt32(nid)

    @dbus.service.method("org.freedesktop.Notifications", in_signature="u")
    def Click(self, nid):
        self.ActionInvoked(nid, "default")

    @dbus.service.signal("org.freedesktop.Notifications", signature="us")
    def ActionInvoked(self, nid, action):
        pass


DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
names = [dbus.service.BusName("org.kde.StatusNotifierWatcher", bus),
         dbus.service.BusName("org.freedesktop.Notifications", bus)]
Watcher(bus, "/StatusNotifierWatcher")
Notifications(bus, "/org/freedesktop/Notifications")
save()
GLib.MainLoop().run()
