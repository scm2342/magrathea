"""Queries of the VM test tray: the properties of the icon, the menu, and a click on a menu item or a notification.
Usage: tray-query.py props | menu | click <id> | notify-click <id>"""

import json
import sys

import dbus

bus = dbus.SessionBus()
service = json.load(open("/tmp/tray.json"))["items"][-1]["service"]
cmd = sys.argv[1]
if cmd == "props":
    p = dbus.Interface(bus.get_object(service, "/StatusNotifierItem"), "org.freedesktop.DBus.Properties")
    tip = p.Get("org.kde.StatusNotifierItem", "ToolTip")
    pix = p.Get("org.kde.StatusNotifierItem", "IconPixmap")
    print(json.dumps({"status": str(p.Get("org.kde.StatusNotifierItem", "Status")), "title": str(tip[2]),
                      "text": str(tip[3]), "pixmaps": [[int(w), int(h), len(d)] for w, h, d in pix]}))
elif cmd == "menu":
    m = dbus.Interface(bus.get_object(service, "/MenuBar"), "com.canonical.dbusmenu")
    rev, layout = m.GetLayout(0, -1, dbus.Array([], signature="s"))

    def walk(node):
        out = []
        for child in node[2]:
            out.append({"id": int(child[0]), "label": str(child[1].get("label", "")),
                        "children": walk(child)})
        return out
    print(json.dumps(walk(layout)))
elif cmd == "click":
    m = dbus.Interface(bus.get_object(service, "/MenuBar"), "com.canonical.dbusmenu")
    m.Event(int(sys.argv[2]), "clicked", dbus.String("", variant_level=1), dbus.UInt32(0))
elif cmd == "notify-click":
    n = dbus.Interface(bus.get_object("org.freedesktop.Notifications", "/org/freedesktop/Notifications"),
                       "org.freedesktop.Notifications")
    n.Click(dbus.UInt32(int(sys.argv[2])))
