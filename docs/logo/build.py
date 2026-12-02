#!/usr/bin/env python3
"""Generates the Magrathea logo: a planet under construction.

The left side of the planet is built (shaded tiles), the right side is still a
wireframe: its vertices are overlay nodes and the arcs are tunnels. A tilted
orbit with a lighthouse node goes around the planet.

One geometry gives all outputs:
  magrathea.svg                 the mark with its background disc (README)
  magrathea-mark.svg            the mark without background
  magrathea-icon.svg            a preview of the launcher icon (bold variant)
  android/app/src/main/res/drawable/ic_launcher_*.xml, mipmap-anydpi/
                                the adaptive icon (foreground, background, monochrome)
  fastlane/metadata/android/en-US/images/icon.png
                                the F-Droid icon (512 px; needs inkscape)
  internal/tray/icons/*.png     the icons of magrathea tray (release 0.29; needs rsvg-convert)

Run: python3 docs/logo/build.py
"""

import math
import os
import shutil
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
RES = os.path.join(ROOT, "android", "app", "src", "main", "res")
FDROID_ICON = os.path.join(ROOT, "fastlane", "metadata", "android", "en-US", "images", "icon.png")

# Palette.
SPACE = "#0B1026"
SPACE_EDGE = "#1A2150"
TILE_DARK = (0x23, 0x1F, 0x6B)   # shaded side of the built surface
TILE_LIGHT = (0x6E, 0x8B, 0xFF)  # lit side of the built surface
WIRE = "#4DABF7"
GOLD = "#FFC94D"

# Sphere orientation (degrees).
TILT_X = -15.0  # north pole toward the viewer
TILT_Z = -18.0  # roll
SPIN = 0.0

LAT_STEP = 22.5
LON_STEP = 22.5
LIGHT = (-0.55, -0.6, 0.58)  # from upper left, in front (y down)


def norm(v):
    n = math.sqrt(sum(c * c for c in v))
    return tuple(c / n for c in v)


LIGHT = norm(LIGHT)


def rot(p):
    x, y, z = p
    # Spin around the polar (y) axis.
    a = math.radians(SPIN)
    x, z = x * math.cos(a) + z * math.sin(a), -x * math.sin(a) + z * math.cos(a)
    # Tilt around x.
    a = math.radians(TILT_X)
    y, z = y * math.cos(a) - z * math.sin(a), y * math.sin(a) + z * math.cos(a)
    # Roll around z.
    a = math.radians(TILT_Z)
    x, y = x * math.cos(a) - y * math.sin(a), x * math.sin(a) + y * math.cos(a)
    return (x, y, z)


def sph(lat, lon):
    la, lo = math.radians(lat), math.radians(lon)
    # y up in model space; the screen y is down, so negate.
    return rot((math.cos(la) * math.sin(lo), -math.sin(la), math.cos(la) * math.cos(lo)))


def to_limb(p):
    """Moves a point behind the sphere onto the visible limb."""
    x, y, z = p
    if z >= 0:
        return (x, y)
    n = math.hypot(x, y) or 1.0
    return (x / n, y / n)


# The east end (exclusive) of the built tiles in each row of tiles: a staircase.
BUILT_TO = {-90.0: 0.0, -67.5: 0.0, -45.0: 0.0, -22.5: 22.5, 0.0: -22.5, 22.5: 0.0, 45.0: -22.5, 67.5: 0.0}
# The tile that is placed now: it floats above its place.
FLYING = (0.0, -22.5)
FLYING_LIFT = 1.06
FLYING_SHIFT = (-0.09, -0.12)


def built(lat, lon):
    """Decides which tiles are already built."""
    lon = (lon + 180.0) % 360.0 - 180.0
    return lon < BUILT_TO[lat]


class Shapes:
    """Primitives in unit coordinates: the sphere has radius 1, centre 0."""

    def __init__(self):
        self.items = []

    def poly(self, pts, fill, alpha=1.0):
        self.items.append(("poly", pts, fill, alpha))

    def line(self, pts, stroke, width, alpha=1.0):
        self.items.append(("line", pts, stroke, width, alpha))

    def circle(self, c, r, fill, alpha=1.0):
        self.items.append(("circle", c, r, fill, alpha))

    def clip_start(self):
        self.items.append(("clip_start",))

    def clip_end(self):
        self.items.append(("clip_end",))


def mix(a, b, t):
    t = max(0.0, min(1.0, t))
    return "#%02X%02X%02X" % tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def edge(a, b, n=6):
    """Samples a lat/lon edge."""
    return [sph(a[0] + (b[0] - a[0]) * i / n, a[1] + (b[1] - a[1]) * i / n) for i in range(n)]


def slerp(p, q, n=24):
    d = max(-1.0, min(1.0, sum(p[i] * q[i] for i in range(3))))
    w = math.acos(d)
    out = []
    for i in range(n + 1):
        t = i / n
        a = math.sin((1 - t) * w) / math.sin(w)
        b = math.sin(t * w) / math.sin(w)
        out.append(tuple(a * p[k] + b * q[k] for k in range(3)))
    return out


# Orbit: a tilted circle around the planet.
ORBIT_R = 1.42
ORBIT_TILT = -17.0  # degrees from the edge-on view
ORBIT_ROLL = -20.0


def orbit_point(t):
    x, y, z = ORBIT_R * math.cos(t), 0.0, ORBIT_R * math.sin(t)
    a = math.radians(ORBIT_TILT)
    y, z = y * math.cos(a) - z * math.sin(a), y * math.sin(a) + z * math.cos(a)
    a = math.radians(ORBIT_ROLL)
    x, y = x * math.cos(a) - y * math.sin(a), x * math.sin(a) + y * math.cos(a)
    return (x, y, z)


def orbit_segments(front):
    """Polylines of the orbit, in front of (z > 0) or behind the planet."""
    segs, cur = [], []
    for i in range(241):
        t = 2 * math.pi * i / 240
        p = orbit_point(t)
        vis = (p[2] > 0) == front
        if vis:
            cur.append((p[0], p[1]))
        elif cur:
            segs.append(cur)
            cur = []
    if cur:
        segs.append(cur)
    return segs


LIGHTHOUSE_T = math.radians(18)

# Nodes on the wireframe side (lat, lon) and the tunnels between them.
NODES = [(45, 22.5), (22.5, 67.5), (22.5, 22.5), (0, 67.5), (-22.5, 22.5), (0, 0)]
LINKS = [(0, 1), (0, 2), (1, 2), (1, 3), (2, 3), (2, 5), (5, 4), (3, 4)]
TILE_GAP = 1.8  # degrees between the built tiles


def node_pos(n):
    lat, lon = n
    return sph(lat, lon + SPIN * 0)  # nodes are on grid vertices


def tile(lat, lon, mono):
    """The projected outline and the colour of one built tile."""
    g = TILE_GAP
    a0, a1 = max(lat + g, -89.0), min(lat + LAT_STEP - g, 89.0)
    corners = [(a0, lon + g), (a0, lon + LON_STEP - g), (a1, lon + LON_STEP - g), (a1, lon + g)]
    c3 = sph(lat + LAT_STEP / 2, lon + LON_STEP / 2)
    ring = []
    for i in range(4):
        ring += edge(corners[i], corners[(i + 1) % 4])
    if not any(p[2] > 0 for p in ring):
        return None, None
    shade = sum(c3[i] * LIGHT[i] for i in range(3))
    col = "#000000" if mono else mix(TILE_DARK, TILE_LIGHT, 0.35 + 0.75 * shade)
    return [to_limb(p) for p in ring], col


def geometry(mono=False, bold=False):
    """bold: thicker lines and less detail, for small sizes (the launcher icon)."""
    k = 1.7 if bold else 1.0
    plain = mono or bold
    s = Shapes()
    wire = WIRE
    # Orbit behind the planet.
    for seg in orbit_segments(front=False):
        s.line(seg, "#000000" if mono else GOLD, 0.035 * k, 0.5)

    # Planet base disc (the dark interior of the wireframe).
    if not mono:
        s.circle((0, 0), 1.0, "#10164A")
    s.clip_start()
    # Back side of the wireframe, faint.
    if not plain:
        for lat in range(-67, 90, 22):
            la = lat + 0.5
            pts = [sph(la, lo) for lo in range(0, 361, 6)]
            back = [(p[0], p[1]) for p in pts if p[2] < 0]
            _polylines(s, pts, lambda p: p[2] < 0, wire, 0.012, 0.25)
        for lo in range(0, 360, int(LON_STEP * 2) // 2):
            pts = [sph(la, lo) for la in range(-90, 91, 6)]
            _polylines(s, pts, lambda p: p[2] < 0, wire, 0.012, 0.25)

    # Front wireframe: parallels and meridians (without the crowded caps).
    w = 0.022 * k
    wc = "#000000" if mono else wire
    wa = 0.45 if mono else 0.9
    lat = -90 + LAT_STEP
    while lat < 90:
        pts = [sph(lat, lo) for lo in range(0, 361, 4)]
        _polylines(s, pts, lambda p: p[2] >= 0, wc, w, wa)
        lat += LAT_STEP
    lon = 0.0
    while lon < 360:
        pts = [sph(la, lon) for la in range(-68, 69, 4)]
        _polylines(s, pts, lambda p: p[2] >= 0, wc, w, wa)
        lon += LON_STEP

    # Built tiles: plates with a small gap, on top of the wireframe.
    lat = -90.0
    while lat < 90:
        lon = 0.0
        while lon < 360:
            if built(lat, lon):
                c3 = sph(lat + LAT_STEP / 2, lon + LON_STEP / 2)
                if c3[2] > -0.15:
                    pts, col = tile(lat, lon, mono)
                    if pts:
                        s.poly(pts, col, 0.8 if mono else 1.0)
            lon += LON_STEP
        lat += LAT_STEP
    s.clip_end()

    # Tunnels and nodes.
    P = [node_pos(n) for n in NODES]
    for a, b in LINKS:
        arc = slerp(P[a], P[b])
        _polylines(s, arc, lambda p: p[2] >= 0, "#000000" if mono else GOLD, 0.03 * k, 0.95)
    for p in P:
        if p[2] > 0.05:
            if not plain:
                s.circle((p[0], p[1]), 0.11, GOLD, 0.22)
            s.circle((p[0], p[1]), 0.06 * (1.3 if bold else 1.0), "#000000" if mono else GOLD)

    # The tile that is placed now: its shadow in the slot, the tile above it.
    pts, col = tile(FLYING[0], FLYING[1], mono)
    if not mono:
        s.poly(pts, "#05081C", 0.85)
    dx, dy = FLYING_SHIFT
    s.poly([(x * FLYING_LIFT + dx, y * FLYING_LIFT + dy) for x, y in pts],
           "#000000" if mono else "#A9BCFF")

    # Limb.
    if not mono:
        s.line(_circle_pts(1.0), "#7FD0FF", 0.03 * k, 0.8)
    else:
        s.line(_circle_pts(1.0), "#000000", 0.06, 1.0)

    # Orbit in front, and the lighthouse.
    for seg in orbit_segments(front=True):
        s.line(seg, "#000000" if mono else GOLD, 0.045 * k, 1.0)
    lh = orbit_point(LIGHTHOUSE_T)
    if not plain:
        s.circle((lh[0], lh[1]), 0.2, GOLD, 0.2)
    if not mono:
        s.circle((lh[0], lh[1]), 0.13, "#FFF1C2")
    s.circle((lh[0], lh[1]), 0.09, "#000000" if mono else GOLD)
    return s


def _circle_pts(r, n=120):
    return [(r * math.cos(2 * math.pi * i / n), r * math.sin(2 * math.pi * i / n)) for i in range(n + 1)]


def _polylines(s, pts, visible, stroke, width, alpha):
    cur = []
    for p in pts:
        if visible(p):
            cur.append((p[0], p[1]))
        else:
            if len(cur) > 1:
                s.line(cur, stroke, width, alpha)
            cur = []
    if len(cur) > 1:
        s.line(cur, stroke, width, alpha)


# ---------- output ----------

def fmt(v):
    return ("%.2f" % v).rstrip("0").rstrip(".")


def path_d(pts, tf, close):
    d = "M" + " L".join("%s,%s" % (fmt(tf(p)[0]), fmt(tf(p)[1])) for p in pts)
    return d + (" Z" if close else "")


def circle_d(c, r, tf, scale):
    x, y = tf(c)
    rr = r * scale
    return "M%s,%s a%s,%s 0 1,0 %s,0 a%s,%s 0 1,0 %s,0 Z" % (
        fmt(x - rr), fmt(y), fmt(rr), fmt(rr), fmt(2 * rr), fmt(rr), fmt(rr), fmt(-2 * rr))


def svg(shapes, size, scale, background):
    cx = cy = size / 2
    tf = lambda p: (cx + p[0] * scale, cy + p[1] * scale)
    out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d">' % (
        size, size, size, size)]
    out.append("<title>Magrathea</title>")
    out.append('<defs><clipPath id="planet"><circle cx="%s" cy="%s" r="%s"/></clipPath>' % (
        fmt(cx), fmt(cy), fmt(scale)))
    out.append('<radialGradient id="space" cx="50%" cy="40%" r="60%"><stop offset="0" stop-color="#'
               + SPACE_EDGE[1:] + '"/><stop offset="1" stop-color="' + SPACE + '"/></radialGradient></defs>')
    if background:
        out.append('<circle cx="%s" cy="%s" r="%s" fill="url(#space)"/>' % (fmt(cx), fmt(cy), fmt(size / 2)))
    for it in shapes.items:
        k = it[0]
        if k == "clip_start":
            out.append('<g clip-path="url(#planet)">')
        elif k == "clip_end":
            out.append("</g>")
        elif k == "poly":
            _, pts, fill, a = it
            out.append('<path d="%s" fill="%s" stroke="%s" stroke-width="0.6" stroke-linejoin="round"%s/>' % (
                path_d(pts, tf, True), fill, fill, _op(a)))
        elif k == "line":
            _, pts, st, w, a = it
            out.append('<path d="%s" fill="none" stroke="%s" stroke-width="%s" stroke-linecap="round" '
                       'stroke-linejoin="round"%s/>' % (path_d(pts, tf, False), st, fmt(w * scale), _op(a, "stroke-")))
        elif k == "circle":
            _, c, r, fill, a = it
            x, y = tf(c)
            out.append('<circle cx="%s" cy="%s" r="%s" fill="%s"%s/>' % (fmt(x), fmt(y), fmt(r * scale), fill,
                                                                          _op(a)))
    out.append("</svg>")
    return "\n".join(out) + "\n"


def _op(a, prefix=""):
    return "" if a >= 0.999 else ' %sopacity="%s"' % ("fill-" if not prefix else prefix, fmt(a))


def vector(shapes, scale, mono=False):
    """Android VectorDrawable, viewport 108 x 108 (adaptive icon)."""
    size = 108
    cx = cy = size / 2
    tf = lambda p: (cx + p[0] * scale, cy + p[1] * scale)
    out = ['<?xml version="1.0" encoding="utf-8"?>',
           '<!-- Generated by docs/logo/build.py. Do not edit. -->',
           '<vector xmlns:android="http://schemas.android.com/apk/res/android"',
           '    android:width="108dp" android:height="108dp"',
           '    android:viewportWidth="108" android:viewportHeight="108">']
    ind = "    "
    for it in shapes.items:
        k = it[0]
        if k == "clip_start":
            out.append(ind + "<group>")
            out.append(ind + '    <clip-path android:pathData="%s"/>' % circle_d((0, 0), 1.0, tf, scale))
            ind += "    "
        elif k == "clip_end":
            ind = ind[:-4]
            out.append(ind + "</group>")
        elif k == "poly":
            _, pts, fill, a = it
            col = "#FFFFFFFF" if mono else fill
            out.append(ind + '<path android:fillColor="%s" android:strokeColor="%s" android:strokeWidth="0.15"'
                       '%s android:pathData="%s"/>' % (col, col, _va(a, "fill"), path_d(pts, tf, True)))
        elif k == "line":
            _, pts, st, w, a = it
            out.append(ind + '<path android:strokeColor="%s" android:strokeWidth="%s" android:strokeLineCap="round"'
                       ' android:strokeLineJoin="round"%s android:pathData="%s"/>' % (
                           "#FFFFFFFF" if mono else st, fmt(w * scale), _va(a, "stroke"), path_d(pts, tf, False)))
        elif k == "circle":
            _, c, r, fill, a = it
            out.append(ind + '<path android:fillColor="%s"%s android:pathData="%s"/>' % (
                "#FFFFFFFF" if mono else fill, _va(a, "fill"), circle_d(c, r, tf, scale)))
    out.append("</vector>")
    return "\n".join(out) + "\n"


def _va(a, kind):
    return "" if a >= 0.999 else ' android:%sAlpha="%s"' % (kind, fmt(a))


def background_vector():
    return """<?xml version="1.0" encoding="utf-8"?>
<!-- Generated by docs/logo/build.py. Do not edit. -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt"
    android:width="108dp" android:height="108dp"
    android:viewportWidth="108" android:viewportHeight="108">
    <path android:pathData="M0,0 H108 V108 H0 Z">
        <aapt:attr name="android:fillColor">
            <gradient android:type="radial" android:centerX="54" android:centerY="44"
                android:gradientRadius="76" android:startColor="%s" android:endColor="%s"/>
        </aapt:attr>
    </path>
</vector>
""" % (SPACE_EDGE, SPACE)


ADAPTIVE = """<?xml version="1.0" encoding="utf-8"?>
<!-- Generated by docs/logo/build.py. Do not edit. -->
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_launcher_background"/>
    <foreground android:drawable="@drawable/ic_launcher_foreground"/>
    <monochrome android:drawable="@drawable/ic_launcher_monochrome"/>
</adaptive-icon>
"""


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    print("wrote", os.path.relpath(path, ROOT))


TRAY = os.path.join(ROOT, "internal", "tray", "icons")
TRAY_SIZES = (22, 32, 48, 64)

# The warning badge of the tray icon (release 0.29, plan 37): an amber disc with "!" in the lower right.
BADGE = (
    '<circle cx="80" cy="80" r="27" fill="#F59F00" stroke="#FFFFFF" stroke-width="5"/>'
    '<rect x="75" y="62" width="10" height="23" rx="4" fill="#1B2230"/>'
    '<circle cx="80" cy="95" r="5.5" fill="#1B2230"/>'
)


def tray_variant(base, grey, warn):
    """A tray icon from the SVG of the icon: grey (not connected) and/or with the warning badge."""
    head, rest = base.split("\n", 1)
    body = rest.rsplit("</svg>", 1)[0]
    if grey:
        body = ('<defs><filter id="grey"><feColorMatrix type="saturate" values="0"/></filter></defs>'
                '<g filter="url(#grey)" opacity="0.75">' + body + "</g>")
    if warn:
        body += BADGE
    return head + "\n" + body + "</svg>\n"


def tray_icons(icon):
    """The icons of magrathea tray (plan 37): connected, not connected, and both with the warning badge, as PNG in the
    sizes of the trays (needs rsvg-convert)."""
    rsvg = shutil.which("rsvg-convert")
    if not rsvg:
        print("rsvg-convert not found: did not write the tray icons")
        return
    os.makedirs(TRAY, exist_ok=True)
    base = svg(icon, 108, 28.0, background=True)  # a larger planet than the launcher icon: readable at 22 px
    for name, grey, warn in (("connected", False, False), ("disconnected", True, False),
                             ("connected-warn", False, True), ("disconnected-warn", True, True)):
        src = os.path.join(TRAY, name + ".svg")
        write(src, tray_variant(base, grey, warn))
        for px in TRAY_SIZES:
            out = os.path.join(TRAY, "%s-%d.png" % (name, px))
            subprocess.run([rsvg, "-w", str(px), "-h", str(px), "-o", out, src], check=True)
        os.remove(src)
        print("wrote", os.path.relpath(TRAY, ROOT), name, TRAY_SIZES)


def main():
    color = geometry()
    icon = geometry(bold=True)
    mono = geometry(mono=True, bold=True)
    # The mark: planet radius 0.6 of the half size, the orbit fits in the disc.
    write(os.path.join(HERE, "magrathea.svg"), svg(color, 512, 150, background=True))
    write(os.path.join(HERE, "magrathea-mark.svg"), svg(color, 512, 170, background=False))
    # Preview of the launcher icon (the same shapes as the adaptive icon, in a circle mask).
    write(os.path.join(HERE, "magrathea-icon.svg"), svg(icon, 108, 22.0, background=True))
    # Adaptive icon: the safe zone is a circle of 66 dp in 108 dp; the orbit (1.45) fits in 33.
    write(os.path.join(RES, "drawable", "ic_launcher_foreground.xml"), vector(icon, 22.0))
    write(os.path.join(RES, "drawable", "ic_launcher_monochrome.xml"), vector(mono, 22.0, mono=True))
    write(os.path.join(RES, "drawable", "ic_launcher_background.xml"), background_vector())
    write(os.path.join(RES, "mipmap-anydpi", "ic_launcher.xml"), ADAPTIVE)
    write(os.path.join(RES, "mipmap-anydpi", "ic_launcher_round.xml"), ADAPTIVE)
    tray_icons(icon)
    inkscape = shutil.which("inkscape")
    if inkscape:
        os.makedirs(os.path.dirname(FDROID_ICON), exist_ok=True)
        subprocess.run([inkscape, os.path.join(HERE, "magrathea.svg"), "-o", FDROID_ICON, "-w", "512"],
                       check=True, stderr=subprocess.DEVNULL)
        print("wrote", os.path.relpath(FDROID_ICON, ROOT))
    else:
        print("inkscape not found: did not write", os.path.relpath(FDROID_ICON, ROOT))


if __name__ == "__main__":
    main()
