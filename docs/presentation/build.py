#!/usr/bin/env python3
"""Generate the Magrathea concept presentation.

This file is the source of the presentation. Do not edit magrathea.odp by hand:
change this file and run ./build.sh. The text follows ASD-STE100 (ADR-0003).
"""
import sys

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

DATE = "2026-12-29"
FONT = "Liberation Sans"
MONO = "Liberation Mono"

NAVY = RGBColor(0x1B, 0x2A, 0x41)
TEAL = RGBColor(0x2A, 0x9D, 0x8F)
TEAL_LIGHT = RGBColor(0xD8, 0xEF, 0xEC)
SAND = RGBColor(0xE9, 0xC4, 0x6A)
SAND_LIGHT = RGBColor(0xFB, 0xF1, 0xD9)
CORAL = RGBColor(0xE7, 0x6F, 0x51)
CORAL_LIGHT = RGBColor(0xFB, 0xE2, 0xDB)
GREY = RGBColor(0x5C, 0x67, 0x77)
GREY_LIGHT = RGBColor(0xEE, 0xF0, 0xF3)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
INK = RGBColor(0x22, 0x22, 0x22)

W, H = Inches(13.333), Inches(7.5)
MARGIN = Inches(0.6)
BODY_TOP = Inches(1.45)

prs = Presentation()
prs.slide_width, prs.slide_height = W, H
BLANK = prs.slide_layouts[6]
_slide_no = 0


# ---------------------------------------------------------------- helpers

def style_run(run, size, color=INK, bold=False, font=FONT):
    run.font.name = font
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color


def set_bullet(p, level, char):
    ppr = p._p.get_or_add_pPr()
    indent = Emu(Inches(0.28 + 0.32 * level))
    ppr.set("marL", str(indent))
    ppr.set("indent", str(-Emu(Inches(0.26))))
    for tag in ("a:buNone", "a:buChar", "a:buAutoNum"):
        for el in ppr.findall(qn(tag)):
            ppr.remove(el)
    bu = ppr.makeelement(qn("a:buChar"), {"char": char})
    ppr.append(bu)


def add_text(slide, left, top, width, height, items, size=18, color=INK,
             bullets=True, anchor=MSO_ANCHOR.TOP, align=PP_ALIGN.LEFT, spacing=6):
    """items: list of str or (level, str). A str that starts with '!' is bold."""
    box = slide.shapes.add_textbox(left, top, width, height)
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.05)
    first = True
    for item in items:
        level, text = item if isinstance(item, tuple) else (0, item)
        bold = text.startswith("!")
        text = text.lstrip("!")
        first_para = first
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.alignment = align
        p.space_after = Pt(spacing)
        if bullets and text and bold:
            p.space_before = Pt(0 if first_para else 8)
        elif bullets and text:
            set_bullet(p, level, "•" if level == 0 else "–")
        run = p.add_run()
        run.text = text
        style_run(run, size - 2 * level, color, bold)
    return box


def header(slide, title, kicker=None):
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, W, Inches(1.1))
    bar.fill.solid()
    bar.fill.fore_color.rgb = NAVY
    bar.line.fill.background()
    accent = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(1.1), W, Inches(0.06))
    accent.fill.solid()
    accent.fill.fore_color.rgb = TEAL
    accent.line.fill.background()
    add_text(slide, MARGIN, Inches(0.18), W - 2 * MARGIN, Inches(0.8), [title],
             size=30, color=WHITE, bullets=False, anchor=MSO_ANCHOR.MIDDLE)
    if kicker:
        add_text(slide, W - Inches(4.6), Inches(0.18), Inches(4.0), Inches(0.8), [kicker],
                 size=14, color=SAND, bullets=False, anchor=MSO_ANCHOR.MIDDLE, align=PP_ALIGN.RIGHT)


def footer(slide):
    global _slide_no
    _slide_no += 1
    add_text(slide, MARGIN, H - Inches(0.45), Inches(8), Inches(0.3),
             [f"Magrathea – {DATE}"], size=10, color=GREY, bullets=False)
    add_text(slide, W - MARGIN - Inches(1), H - Inches(0.45), Inches(1), Inches(0.3),
             [str(_slide_no)], size=10, color=GREY, bullets=False, align=PP_ALIGN.RIGHT)


def new_slide(title, kicker=None):
    s = prs.slides.add_slide(BLANK)
    header(s, title, kicker)
    footer(s)
    return s


def box(slide, left, top, width, height, lines, fill=TEAL_LIGHT, line=TEAL, size=14,
        color=INK, shape=MSO_SHAPE.ROUNDED_RECTANGLE, bold_first=True, align=PP_ALIGN.CENTER):
    shp = slide.shapes.add_shape(shape, left, top, width, height)
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    shp.line.color.rgb = line
    shp.line.width = Pt(1.25)
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        shp.adjustments[0] = 0.08
    tf = shp.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.08)
    for i, text in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        run = p.add_run()
        run.text = text
        style_run(run, size if i == 0 else size - 2, color, bold=(bold_first and i == 0))
    return shp


def arrow(slide, x1, y1, x2, y2, color=GREY, both=False, width=1.75):
    # A freeform line, not a connector: LibreOffice turns pptx connectors into elbow connectors.
    fb = slide.shapes.build_freeform(int(x1), int(y1), scale=1.0)
    fb.add_line_segments([(int(x2), int(y2))], close=False)
    c = fb.convert_to_shape()
    c.fill.background()
    c.line.color.rgb = color
    c.line.width = Pt(width)
    ln = c.line._get_or_add_ln()
    ln.append(ln.makeelement(qn("a:tailEnd"), {"type": "triangle"}))
    if both:
        ln.append(ln.makeelement(qn("a:headEnd"), {"type": "triangle"}))
    return c


def table(slide, left, top, width, header_row, rows, col_widths, size=13, row_h=0.42,
          header_fill=NAVY, zebra=GREY_LIGHT, highlight=None, margin_tb=0.04):
    """highlight: dict row_index -> fill color."""
    n_rows, n_cols = len(rows) + 1, len(header_row)
    shp = slide.shapes.add_table(n_rows, n_cols, left, top, width, Inches(row_h * n_rows))
    tbl = shp.table
    total = sum(col_widths)
    for i, cw in enumerate(col_widths):
        tbl.columns[i].width = Emu(int(width * cw / total))
    for r in range(n_rows):
        tbl.rows[r].height = Inches(row_h)
        for c in range(n_cols):
            cell = tbl.cell(r, c)
            text = header_row[c] if r == 0 else rows[r - 1][c]
            cell.margin_left = cell.margin_right = Inches(0.08)
            cell.margin_top = cell.margin_bottom = Inches(margin_tb)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            tf = cell.text_frame
            tf.word_wrap = True
            tf.paragraphs[0].text = ""
            run = tf.paragraphs[0].add_run()
            bold = r == 0 or text.startswith("!")
            run.text = text.lstrip("!")
            style_run(run, size, WHITE if r == 0 else INK, bold=bold)
            cell.fill.solid()
            if r == 0:
                cell.fill.fore_color.rgb = header_fill
            elif highlight and (r - 1) in highlight:
                cell.fill.fore_color.rgb = highlight[r - 1]
            else:
                cell.fill.fore_color.rgb = zebra if r % 2 == 0 else WHITE
    return tbl


def code(slide, left, top, width, height, lines, size=12):
    """A code block: monospace text on a light background."""
    shp = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, left, top, width, height)
    shp.fill.solid()
    shp.fill.fore_color.rgb = GREY_LIGHT
    shp.line.color.rgb = GREY
    shp.line.width = Pt(0.75)
    tf = shp.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.margin_left = tf.margin_right = Inches(0.12)
    tf.margin_top = Inches(0.08)
    for i, text in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = PP_ALIGN.LEFT
        p.space_after = Pt(1)
        run = p.add_run()
        run.text = text
        style_run(run, size, GREY if text.startswith("#") else INK, font=MONO)
    return shp


def callout(slide, left, top, width, height, title, text, fill=SAND_LIGHT, line=SAND, size=15):
    shp = box(slide, left, top, width, height, [title, text], fill=fill, line=line, size=size,
              align=PP_ALIGN.LEFT)
    return shp


# ---------------------------------------------------------------- slides

# 1 Title
s = prs.slides.add_slide(BLANK)
bg = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, W, H)
bg.fill.solid()
bg.fill.fore_color.rgb = NAVY
bg.line.fill.background()
band = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(4.55), W, Inches(0.08))
band.fill.solid()
band.fill.fore_color.rgb = TEAL
band.line.fill.background()
add_text(s, MARGIN, Inches(2.0), W - 2 * MARGIN, Inches(1.4), ["Magrathea"], size=60,
         color=WHITE, bullets=False)
add_text(s, MARGIN, Inches(3.3), W - 2 * MARGIN, Inches(1.0),
         ["A distributed management system for Nebula networks"], size=26, color=SAND, bullets=False)
add_text(s, MARGIN, Inches(4.9), W - 2 * MARGIN, Inches(1.2),
         ["Concept, plan and setup", f"Status: Phases 1 to 8 (releases 0.2 to 0.59) – {DATE}"], size=18, color=WHITE, bullets=False)
_slide_no += 1

# 2 Problem
s = new_slide("The problem", "Why Magrathea")
add_text(s, MARGIN, BODY_TOP, Inches(7.4), Inches(5.2), [
    "!Nebula is a good overlay network, but it has no management system.",
    "Admins sign certificates manually with nebula-cert and copy them to each host.",
    "Each host has its firewall rules in a local config.yml. No central location shows who can communicate.",
    "Onboarding of a new machine has many manual steps.",
    "Certificate rotation is difficult. Thus, most admins use long lifetimes.",
    "Long lifetimes make revocation a problem.",
], size=20)
callout(s, Inches(8.4), BODY_TOP + Inches(0.2), Inches(4.3), Inches(4.4),
        "Magrathea gives:",
        "• central certificates and policy\n• short-lived certificates with automatic renewal\n"
        "• no single point of failure\n• onboarding in less than one minute\n• CLI, TUI, web GUI, MCP and an Android app",
        fill=TEAL_LIGHT, line=TEAL, size=18)

# 3 Design goals
s = new_slide("Design goals and priorities", "ADR-0002")
pri = [("1", "Security", "No shared CA key. Short-lived certificates. Signed cluster membership.", CORAL_LIGHT, CORAL),
       ("1", "Resilience", "The same guarantees as Nebula. One node is sufficient for renewal.", CORAL_LIGHT, CORAL),
       ("2", "Ease of use", "Join with a QR code. No manual certificate work. Safe defaults.", SAND_LIGHT, SAND),
       ("3", "All other properties", "Performance, number of functions, development speed.", GREY_LIGHT, GREY)]
y = BODY_TOP
for rank, name, desc, fill, line in pri:
    box(s, MARGIN, y, Inches(0.9), Inches(0.85), [rank], fill=line, line=line, size=26, color=WHITE)
    box(s, MARGIN + Inches(1.05), y, Inches(5.6), Inches(0.85), [name, desc], fill=fill, line=line,
        size=17, align=PP_ALIGN.LEFT)
    y += Inches(1.0)
add_text(s, Inches(7.7), BODY_TOP, Inches(5.1), Inches(5), [
    "!Rules for conflicts",
    "Resilience must not need a weaker security property.",
    "If security and resilience conflict, the default is the secure option.",
    "The admin can select the resilient option explicitly. The documentation tells the risk.",
    "Ease of use must not decrease security or resilience.",
    "!Make the secure and resilient path the easy path.",
], size=17)

# 4 Requirements -> solutions
s = new_slide("Requirements and solutions", "plans/01–03, 10–12")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Requirement", "Solution", "Reference"], [
    ["Central certificate management", "Magrathea issues all certificates. Groups are in the certificate.", "02, ADR-0006"],
    ["Central firewall: who talks to whom", "A policy compiler makes firewall.inbound for each host.", "02"],
    ["Short-lived certificates", "Automatic renewal. The admin sets an outage budget.", "02, 08, ADR-0007"],
    ["First certificate only for Magrathea", "Bootstrap certificate with only the group mg:bootstrap.", "02, ADR-0007"],
    ["Same resilience as Nebula", "One CA for each node. Renewal from a local replica, no quorum.", "07, 08"],
    ["Magrathea on the lighthouses", "magrathea server + magrathea nebula on each lighthouse.", "02, ADR-0009"],
    ["Onboarding: QR, file, link, domain, OIDC", "One join descriptor with different encodings.", "03"],
    ["Admin controls new devices", "Approval modes: auto, auto-restricted, holding, approval, deny.", "03"],
    ["TUI, web GUI, Android app", "One API (Connect/gRPC) for all frontends.", "02, 05"],
    ["Same platforms as Nebula", "Static Go binary. Nix builds all targets. Order: Linux, Android, others.", "09, ADR-0013"],
    ["DNS in the network", "Overlay DNS on each node + stub resolver with a local cache on each client.", "10, ADR-0015"],
    ["Standard gateway, routing", "Subnet gateways and exit nodes through unsafe_routes. The gateway enforces.", "10, ADR-0016"],
    ["User overrides, security not on client", "Override rules: simple / advanced / locked. Controls only on other hosts.", "10, ADR-0014/17"],
    ["MCP server, review of changes, debugging", "MCP offers what the user can do. Changes are proposals. Opt-in debug mode.", "11, ADR-0020–22"],
    ["Monitoring", "Prometheus, logs, OpenTelemetry. magrathea monitor for all servers.", "12, ADR-0023"],
], [3.2, 6.2, 1.8], size=11, row_h=0.335)

# 5 Architecture overview
s = new_slide("Architecture overview", "plans/02")
cl_left, cl_top, cl_w, cl_h = MARGIN, BODY_TOP, W - 2 * MARGIN, Inches(2.75)
cluster = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, cl_left, cl_top, cl_w, cl_h)
cluster.adjustments[0] = 0.04
cluster.fill.solid()
cluster.fill.fore_color.rgb = GREY_LIGHT
cluster.line.color.rgb = GREY
cluster.line.dash_style = 4
add_text(s, cl_left + Inches(0.15), cl_top + Inches(0.05), Inches(5), Inches(0.4),
         ["!Magrathea cluster (Raft)"], size=14, color=GREY, bullets=False)
node_w, gap = Inches(3.35), Inches(0.7)
nodes_x = [cl_left + (cl_w - 3 * node_w - 2 * gap) / 2 + i * (node_w + gap) for i in range(3)]
labels = [("node A – lighthouse", "CA_A"), ("node B – lighthouse", "CA_B"), ("node C – any host", "CA_C")]
for x, (name, ca) in zip(nodes_x, labels):
    add_text(s, x, cl_top + Inches(0.45), node_w, Inches(0.35), [f"!{name}"], size=13,
             color=NAVY, bullets=False, align=PP_ALIGN.CENTER)
    box(s, x, cl_top + Inches(0.85), node_w, Inches(0.8),
        ["magrathea server", f"API, signer ({ca}), policy compiler, SQLite replica"], size=14)
    box(s, x, cl_top + Inches(1.8), node_w, Inches(0.7),
        ["magrathea nebula", "lighthouse / relay (separate process)"], fill=WHITE, line=NAVY, size=14)
for i in range(2):
    y_mid = cl_top + Inches(1.25)
    arrow(s, nodes_x[i] + node_w + Inches(0.05), y_mid, nodes_x[i + 1] - Inches(0.05), y_mid,
          color=TEAL, both=True, width=2.25)
    add_text(s, nodes_x[i] + node_w, cl_top + Inches(0.85), gap, Inches(0.35), ["raft"], size=11,
             color=TEAL, bullets=False, align=PP_ALIGN.CENTER)

cli_top = cl_top + cl_h + Inches(1.0)
clients = [("magrathea agent", "+ magrathea nebula (2 units)"), ("CLI of the users", "login, admin, change (Phase 1)"),
           ("Android app", "VpnService + Nebula library"), ("TUI / web GUI / MCP", "admin, user, AI tools")]
cw = Inches(2.75)
cgap = (cl_w - 4 * cw) / 3
for i, (a, b) in enumerate(clients):
    x = cl_left + i * (cw + cgap)
    box(s, x, cli_top, cw, Inches(0.85), [a, b], fill=SAND_LIGHT, line=SAND, size=14)
    arrow(s, x + cw / 2, cli_top - Inches(0.05), x + cw / 2, cl_top + cl_h + Inches(0.05), color=NAVY)
add_text(s, cl_left, cl_top + cl_h + Inches(0.2), cl_w, Inches(0.5),
         ["API through Nebula (primary)  ·  public HTTPS (enrollment and last fallback)"],
         size=13, color=NAVY, bullets=False, align=PP_ALIGN.CENTER)

# 5a Roles
s = new_slide("What do server, agent and nebula mean?", "Phase 1, ADR-0009")
roles = [
    ("magrathea server", "the server node", TEAL_LIGHT, TEAL, [
        "CA of the node: issues and renews all certificates",
        "API: TCP 4242 (TLS with pins, signed requests)",
        "State: Raft (one voter in Phase 1) + SQLite",
        "Policy compiler: a Nebula config for each host",
        "Audit log, issue log, metrics on 127.0.0.1:9464",
        "User magrathea, no capabilities",
    ]),
    ("magrathea nebula", "the data plane", WHITE, NAVY, [
        "Nebula as a library in the same binary",
        "On the server host: the lighthouse (UDP 4242)",
        "On a device: the tunnel interface mg0",
        "Starts from the last configuration on the disk",
        "Never needs Magrathea to start or to operate",
        "User magrathea-nebula, only CAP_NET_ADMIN",
    ]),
    ("magrathea agent", "on each device", SAND_LIGHT, SAND, [
        "join: enrollment with a join file or MGJ1 text",
        "Renewal, configuration, reload of Nebula",
        "Dead-man rollback of a bad configuration",
        "Agent socket for the CLI of the users",
        "DNS stub resolver, port 53 (0.4)",
        "User magrathea, only CAP_NET_BIND_SERVICE",
    ]),
]
cw3 = (W - 2 * MARGIN - Inches(0.6)) / 3
for i, (name, sub, fill, line, items) in enumerate(roles):
    x = MARGIN + i * (cw3 + Inches(0.3))
    box(s, x, BODY_TOP, cw3, Inches(0.8), [name, sub], fill=fill, line=line, size=17)
    add_text(s, x, BODY_TOP + Inches(0.95), cw3, Inches(3.3), items, size=14)
add_text(s, MARGIN, BODY_TOP + Inches(4.35), W - 2 * MARGIN, Inches(1.4), [
    "One binary. Two systemd units for each role (Nebula and the Magrathea process), or one command: magrathea up. "
    "A failure of Magrathea does not stop the tunnels.",
    "The users run magrathea login, admin and change as normal users. The agent signs for them through its socket.",
    "No process runs as root. Root: the installation, magrathea-join / -server-init, and magrathea up (it only starts and stops).",
], size=14)

# 5a2 Three ways to run
s = new_slide("Three ways to run Magrathea", "doc/installation.md")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Way", "For", "Start at boot", "Start", "Remove"], [
    ["!NixOS module", "NixOS hosts", "yes", "services.magrathea.{server,agent}.enable", "remove the options; the state stays"],
    ["!systemd installation", "other Linux hosts that must always run; all server nodes", "yes",
     "sudo magrathea install [-server]", "sudo magrathea uninstall [-purge]"],
    ["!magrathea up", "one user, a laptop, a test; no installation, no systemd", "no", "sudo magrathea up",
     "magrathea down; rm -r ~/.local/state/magrathea"],
], [1.9, 3.2, 1.2, 3.1, 2.7], size=13, row_h=0.75)
add_text(s, MARGIN, BODY_TOP + Inches(3.3), W - 2 * MARGIN, Inches(2.2), [
    "All three run the same two processes: Nebula (only CAP_NET_ADMIN) and the Magrathea process (agent: only "
    "CAP_NET_BIND_SERVICE for the DNS; node: no privileges).",
    "Use one way for each host. magrathea up refuses to start when the systemd units run.",
    "The release has a static binary, SHA256SUMS and minisign signatures; NixOS uses the flake.",
    "Before you remove the state of a device, revoke it: magrathea admin device revoke <name>.",
], size=15)

# 5d2 End-user mode
s = new_slide("One command for one user: magrathea up", "questions 74–76")
code(s, MARGIN, BODY_TOP, Inches(6.4), Inches(1.35), [
    "sudo magrathea up owner.mgjoin   # first time: join, then run",
    "sudo magrathea up                # later",
    "magrathea status                 # another terminal",
    "magrathea down                   # or Ctrl-C",
    "magrathea login; magrathea admin …   # no options",
], size=12)
table(s, MARGIN, BODY_TOP + Inches(1.65), Inches(6.4), ["Process", "User", "Privileges"], [
    ["magrathea up", "root", "only starts and stops"],
    ["magrathea nebula", "the user", "only CAP_NET_ADMIN"],
    ["magrathea agent", "the user", "only CAP_NET_BIND_SERVICE"],
], [2.2, 1.6, 2.6], size=13, row_h=0.45)
add_text(s, Inches(7.3), BODY_TOP, Inches(5.43), Inches(5.5), [
    "!No installation, no systemd",
    "State in ~/.local/state/magrathea of the user (also nebula.log).",
    "Nebula runs as a child in its own session; its output goes to a file (ADR-0009).",
    "!Stop and failures",
    "Ctrl-C and magrathea down stop both: no surprise for the user.",
    "A crash of the agent: Nebula continues, up starts the agent again.",
    "A crash of up: Nebula continues, the next up re-adopts it.",
    "!Limits",
    "No start at boot: use magrathea install for that.",
    "One mode per host: up refuses when the units run.",
    "Tested: VM test up-mode.",
], size=14)

# 5b Minimal network
s = new_slide("A minimal network (Phase 1)", "doc/getting-started.md")
srv_x, srv_y = MARGIN, BODY_TOP + Inches(0.2)
box(s, srv_x, srv_y, Inches(3.9), Inches(0.55), ["server host  vpn.example.com"], fill=NAVY, line=NAVY,
    size=15, color=WHITE)
box(s, srv_x, srv_y + Inches(0.65), Inches(3.9), Inches(0.75), ["magrathea server", "TCP 4242 – overlay 10.87.0.1"],
    size=14)
box(s, srv_x, srv_y + Inches(1.5), Inches(3.9), Inches(0.75), ["magrathea nebula", "lighthouse – UDP 4242"],
    fill=WHITE, line=NAVY, size=14)
dx = Inches(8.2)
for name, ip, yy in [("laptop of alice (owner)", "10.87.0.16 – active", srv_y),
                     ("db (server)", "10.87.0.17 – holding → active", srv_y + Inches(2.4))]:
    box(s, dx, yy, Inches(4.5), Inches(0.55), [name], fill=NAVY, line=NAVY, size=15, color=WHITE)
    box(s, dx, yy + Inches(0.65), Inches(2.15), Inches(0.75), ["agent", ip], fill=SAND_LIGHT, line=SAND, size=13)
    box(s, dx + Inches(2.35), yy + Inches(0.65), Inches(2.15), Inches(0.75), ["nebula", "mg0"], fill=WHITE,
        line=NAVY, size=13)
arrow(s, dx - Inches(0.05), srv_y + Inches(1.0), srv_x + Inches(3.95), srv_y + Inches(1.0), color=TEAL, both=True)
add_text(s, Inches(4.6), srv_y + Inches(0.55), Inches(3.5), Inches(0.5), ["join: HTTPS + pins; then the API"],
         size=12, color=TEAL, bullets=False, align=PP_ALIGN.CENTER)
arrow(s, dx - Inches(0.05), srv_y + Inches(3.4), srv_x + Inches(3.95), srv_y + Inches(1.9), color=TEAL, both=True)
add_text(s, Inches(4.5), srv_y + Inches(2.9), Inches(2.4), Inches(0.6), ["renewal, config (overlay)"],
         size=12, color=TEAL, bullets=False)
arrow(s, Inches(11.6), srv_y + Inches(1.45), Inches(11.6), srv_y + Inches(2.35), color=CORAL, both=True, width=2.5)
add_text(s, Inches(9.4), srv_y + Inches(1.6), Inches(2.1), Inches(0.6), ["Nebula tunnel (policy)"],
         size=12, color=CORAL, bullets=False, align=PP_ALIGN.RIGHT)
add_text(s, MARGIN, BODY_TOP + Inches(4.35), Inches(5.9), Inches(1.2), [
    "One server host with a public address: the node and the only lighthouse.",
    "Devices: one agent and one Nebula each. No inbound port on the devices.",
], size=14)
add_text(s, Inches(6.9), BODY_TOP + Inches(4.35), Inches(5.83), Inches(1.2), [
    "The owner administers from the own laptop: magrathea admin …",
    "Default deny: only the policy and the API invariants permit traffic.",
], size=14)

# 5c Step 1
s = new_slide("Step 1: the first server node (and lighthouse)", "doc/admin/server-nodes.md")
add_text(s, MARGIN, BODY_TOP - Inches(0.05), Inches(6.0), Inches(0.35), ["!1a. NixOS"], size=14, bullets=False)
code(s, MARGIN, BODY_TOP + Inches(0.3), Inches(6.0), Inches(0.85), [
    "services.magrathea.server.enable = true;",
    "sudo nixos-rebuild switch",
], size=12)
add_text(s, Inches(6.9), BODY_TOP - Inches(0.05), Inches(5.83), Inches(0.35), ["!1b. Other Linux (systemd)"], size=14,
         bullets=False)
code(s, Inches(6.9), BODY_TOP + Inches(0.3), Inches(5.83), Inches(0.85), [
    "sudo ./magrathea install -server",
    "# then open TCP and UDP 4242",
], size=12)
add_text(s, MARGIN, BODY_TOP + Inches(1.25), W - 2 * MARGIN, Inches(0.7), [
    "Both make the users magrathea and magrathea-nebula, the units magrathea-server and magrathea-server-nebula, and "
    "the command magrathea-server-init. The units wait until the network exists.",
], size=13, bullets=False)
add_text(s, MARGIN, BODY_TOP + Inches(2.0), Inches(6.0), Inches(0.35), ["!Then, on both: make the network"], size=14,
         bullets=False)
code(s, MARGIN, BODY_TOP + Inches(2.35), Inches(6.0), Inches(1.3), [
    "sudo magrathea-server-init -network home \\",
    "  -owner alice -endpoint vpn.example.com \\",
    "  -root-key /root/magrathea-root.key",
    "curl -sk https://127.0.0.1:4242/healthz",
], size=12)
add_text(s, Inches(6.9), BODY_TOP + Inches(2.0), Inches(5.83), Inches(3.5), [
    "-network: the name; DNS zone home.internal",
    "-owner: the login of the first user (role owner)",
    "-endpoint: the public name; the devices connect to it",
    "-root-key: the offline root key; move it to a safe",
    "!Result",
    "The CA of the node, the state, the network fingerprint, and an invitation for alice: owner.mgjoin (24 h, one "
    "device). The node and its lighthouse start.",
], size=13)

# 5c2 Step 2
s = new_slide("Step 2: the first device (the laptop of the owner)", "doc/user/join.md")
cols = [("2a. magrathea up", ["sudo magrathea up \\", "  -name laptop owner.mgjoin", "# runs until Ctrl-C"],
         ["Shows the fingerprint: compare, type y.", "Makes the keys, enrolls, runs Nebula and the agent.",
          "State: ~/.local/state/magrathea."]),
        ("2b. Other Linux (systemd)", ["sudo ./magrathea install", "sudo usermod -a -G \\", "  magrathea-users alice",
                                       "sudo magrathea-join \\", "  -name laptop owner.mgjoin"],
         ["install: units of a device + magrathea-join.", "The group lets alice use login, admin, change.",
          "join: compare the fingerprint, type y."]),
        ("2c. NixOS", ["services.magrathea.agent.enable = true;", "services.magrathea.agent.users = [\"alice\"];",
                       "sudo nixos-rebuild switch", "sudo magrathea-join \\", "  -name laptop owner.mgjoin"],
         ["The same users, units and command as 2b.", "join: as in 2b."]),
]
cw3 = (W - 2 * MARGIN - Inches(0.6)) / 3
for i, (title, cmds, notes) in enumerate(cols):
    x = MARGIN + i * (cw3 + Inches(0.3))
    add_text(s, x, BODY_TOP - Inches(0.05), cw3, Inches(0.35), ["!" + title], size=14, bullets=False)
    code(s, x, BODY_TOP + Inches(0.3), cw3, Inches(1.55), cmds, size=10)
    add_text(s, x, BODY_TOP + Inches(1.95), cw3, Inches(1.8), notes, size=12)
add_text(s, MARGIN, BODY_TOP + Inches(3.6), W - 2 * MARGIN, Inches(0.35), ["!Then, on all: the laptop is active"],
         size=14, bullets=False)
code(s, MARGIN, BODY_TOP + Inches(3.95), Inches(6.0), Inches(0.75), [
    "magrathea status        # with up",
    "sudo magrathea status   # systemd, NixOS",
], size=12)
add_text(s, Inches(6.9), BODY_TOP + Inches(3.95), Inches(5.83), Inches(1.0), [
    "status: the device, its overlay address, its certificates and the tunnels of Nebula.",
], size=13)

# 5e Steps 3 and 4
s = new_slide("Steps 3 and 4: credentials and a server db", "doc/user/account.md, doc/admin/devices.md")
add_text(s, MARGIN, BODY_TOP - Inches(0.05), Inches(6.3), Inches(0.35), ["!Step 3: as alice on the laptop"], size=14,
         bullets=False)
code(s, MARGIN, BODY_TOP + Inches(0.3), Inches(6.3), Inches(1.05), [
    "magrathea credential setup  # password, TOTP, recovery codes",
    "magrathea login             # session: 12 h, this device",
    "magrathea whoami",
], size=12)
add_text(s, MARGIN, BODY_TOP + Inches(1.5), Inches(6.3), Inches(0.35), ["!Step 4: a server db"], size=14, bullets=False)
code(s, MARGIN, BODY_TOP + Inches(1.85), Inches(6.3), Inches(2.3), [
    "# laptop: profile and invitation",
    "magrathea admin profile put -name servers \\",
    "  -outage-budget 72h",
    "magrathea admin token create -profile servers \\",
    "  -mode holding -out db.mgjoin",
    "# db: join with up, install or NixOS → a code",
    "sudo magrathea up -name db db.mgjoin",
    "# laptop: compare the code, approve",
    "magrathea admin device list",
    "magrathea admin device approve db",
], size=12)
add_text(s, Inches(7.2), BODY_TOP, Inches(5.53), Inches(5.5), [
    "!credential setup",
    "Password (≥ 12 characters), a TOTP account for the authenticator app, 10 recovery codes: keep them offline.",
    "!profile put",
    "Settings of a group of devices. Outage budget 72 h: certificates live 4/3 × (72 h + 2 min).",
    "!token create -mode holding",
    "An invitation for one device. holding: quarantine until approval; only the API of the node.",
    "!device approve",
    "db becomes active and gets its certificate with its groups.",
], size=13)

# 5e2 Step 5
s = new_slide("Step 5: allow traffic with a policy", "doc/admin/policy.md")
add_text(s, MARGIN, BODY_TOP - Inches(0.05), Inches(6.3), Inches(0.35), ["!home.mgpolicy (default deny)"], size=14,
         bullets=False)
code(s, MARGIN, BODY_TOP + Inches(0.3), Inches(6.3), Inches(0.75), [
    "allow from user:alice to any icmp, tcp/22",
    "allow from user:alice to device:db tcp/5432",
], size=12)
code(s, MARGIN, BODY_TOP + Inches(1.25), Inches(6.3), Inches(0.75), [
    "magrathea admin policy set home.mgpolicy",
    "ping <overlay address of db>",
], size=12)
add_text(s, MARGIN, BODY_TOP + Inches(2.2), Inches(6.3), Inches(3.0), [
    "policy set checks the policy and makes a signed change set: a new revision in a hash chain.",
    "The server node compiles a Nebula firewall for each device. The agents apply it in some seconds.",
    "A bad configuration: the agent rolls back in 60 s (dead-man check).",
], size=14)
add_text(s, Inches(7.2), BODY_TOP - Inches(0.05), Inches(5.53), Inches(0.35), ["!Daily tasks"], size=14, bullets=False)
code(s, Inches(7.2), BODY_TOP + Inches(0.3), Inches(5.53), Inches(1.75), [
    "magrathea admin group create web",
    "magrathea admin device groups web1 web",
    "magrathea admin device revoke <name>",
    "magrathea admin policy show",
    "magrathea change list | show <n>",
    "magrathea change rollback <n>",
    "magrathea admin audit list -since 24h",
], size=12)
add_text(s, Inches(7.2), BODY_TOP + Inches(2.25), Inches(5.53), Inches(2.4), [
    "A revoked device loses all tunnels at once (blocklist). A revocation can not be rolled back.",
], size=14)

# 5e3 Governance
s = new_slide("Governance: review, step-up, four-eyes, break-glass", "release 0.2, plan 19")
table(s, MARGIN, BODY_TOP, Inches(6.6), ["Risk class", "Examples", "Approval"], [
    ["!low", "rename, group, narrower policy", "the author"],
    ["!medium", "policy on < 10 hosts, approve a device", "the author + step-up"],
    ["!high", "policy on many hosts, disable a user", "+ a second owner/admin *"],
    ["!critical", "roles, a new user with roles", "+ a second owner/admin *"],
], [1.4, 3.1, 2.1], size=13, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: SAND_LIGHT, 3: CORAL_LIGHT})
add_text(s, MARGIN, BODY_TOP + Inches(3.2), Inches(6.6), Inches(2.2), [
    "* when the network has two or more active owners or admins (the state before the change).",
    "Step-up: a login with password and TOTP in the last 10 minutes (magrathea login -step-up).",
    "Each approval signs the effects that the server node calculates.",
], size=13)
code(s, Inches(7.4), BODY_TOP, Inches(5.33), Inches(2.6), [
    "# Alice: a high change → a proposal",
    "magrathea admin user disable carol",
    "# Bob: review and approve (or reject)",
    "magrathea change list -proposed",
    "magrathea change show <ID>",
    "magrathea change approve <ID>",
    "# break-glass: Alice alone, root key",
    "magrathea change approve -root-key <file> <ID>",
], size=11)
add_text(s, Inches(7.4), BODY_TOP + Inches(2.8), Inches(5.33), Inches(2.6), [
    "Break-glass (ADR-0035): only an owner, with the offline root key; an alert for all admins.",
    "Proposals expire after 7 days; a change of the base revision is a conflict.",
    "Tested: VM test governance (two admins, break-glass).",
], size=13)

# 5e4 TUI
s = new_slide("The TUI: magrathea tui", "release 0.3, plan 20")
code(s, MARGIN, BODY_TOP, Inches(6.3), Inches(3.0), [
    "Magrathea · home · alice (owner) · session 11h59m   ● 1 pending device",
    " 1 This device  2 Devices  3 Users  4 Groups  5 Policy  6 Cert…",
    "──────────────────────────────────────────────────────────────",
    "Approve device phone",
    "",
    "Review: risk medium",
    "  New certificate: phone",
    "",
    "Compare the verification code with the code on the device: QWN-HYN",
    "",
    "Apply this change? y yes · n no",
], size=9)
add_text(s, MARGIN, BODY_TOP + Inches(3.2), Inches(6.3), Inches(2.2), [
    "The screen of the VM test tui (Alice approves the phone of Bob).",
    "Same agent socket, session and review as the CLI; the server checks each request (ADR-0014).",
], size=13)
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    "!Views",
    "This device (all users): certificates, Nebula, tunnels",
    "Devices (pending first), Users, Groups, Policy, Certificates, Audit, Changes – with a read role",
    "Badge: pending devices and proposals that wait for you",
    "!Actions (each with the review; step-up in the TUI)",
    "Devices: approve, reject, revoke, rename; users: disable, enable",
    "Proposals: approve, reject; policy: edit in $EDITOR",
    "Add device: a token for your next device as a QR code; without a role in the mode approval (question 85)",
    "!Only in the CLI",
    "New users, roles, other tokens, rollback, break-glass",
], size=13)

# 5e5 DNS
s = new_slide("Overlay DNS with systemd-resolved", "release 0.4, plan 21")
steps = [("application", "db.alice.home.internal?"), ("systemd-resolved", "~home.internal → mg0"),
         ("agent stub", "own overlay IP :53, zone view"), ("answer", "A / AAAA / CNAME, authoritative")]
bw = Inches(2.75)
for i, (title, text) in enumerate(steps):
    x = MARGIN + i * (bw + Inches(0.35))
    box(s, x, BODY_TOP, bw, Inches(1.0), [title, text], fill=TEAL_LIGHT if i % 2 else SAND_LIGHT,
        line=TEAL if i % 2 else SAND, size=14)
    if i < len(steps) - 1:
        arrow(s, x + bw, BODY_TOP + Inches(0.5), x + bw + Inches(0.35), BODY_TOP + Inches(0.5), color=NAVY)
add_text(s, MARGIN, BODY_TOP + Inches(1.3), Inches(6.2), Inches(4.0), [
    "!Names",
    "<device>.<login>.<zone>, <device>.<zone> (profiles), <node>.<zone>",
    "Admin records A, AAAA, CNAME: magrathea admin dns record add|list|remove",
    "Filtered view: only the hosts that the device can reach under the policy",
    "!Resilience",
    "The zone view comes with the configuration; the names resolve also without a server node",
], size=13)
add_text(s, Inches(7.1), BODY_TOP + Inches(1.3), Inches(5.63), Inches(4.0), [
    "!Privileges (spike resolved)",
    "Agent: only CAP_NET_BIND_SERVICE (stub on port 53)",
    "magrathea nebula: resolvectl through a polkit rule for magrathea-nebula only",
    "magrathea up: the root parent sets resolved",
    "!Tested",
    "VM tests spike-resolved and dns (policy view, admin records, node down, Nebula restart)",
    "Found by the VM test: dhcpcd removed the link DNS; the keeper sets it again",
], size=13)

# 5e6 MCP
s = new_slide("MCP server for AI tools: magrathea mcp", "release 0.5, plan 22")
code(s, MARGIN, BODY_TOP, Inches(6.3), Inches(1.2), [
    '{ "mcpServers": { "magrathea":',
    '    { "command": "magrathea", "args": ["mcp"] } } }',
    "magrathea mcp -local      # this device, no login",
], size=12)
table(s, MARGIN, BODY_TOP + Inches(1.45), Inches(6.3), ["Class", "Tools"], [
    ["Read", "devices, users, groups, policy, certificates, audit, revisions, proposals, DNS"],
    ["Analyze", "explain_reachability (rules + policy lines), preview_policy"],
    ["Propose", "policy, groups, approve/revoke/rename a device, DNS records, join token"],
    ["Never", "keys, token values, approvals, debug"],
], [1.3, 5.0], size=12, row_h=0.5, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: SAND_LIGHT, 3: CORAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    "!A human approves each change",
    "A proposal changes nothing: the author reviews and approves it in the CLI or TUI",
    "Origin mcp: <client name> (not verified) in the review, the list and the audit log",
    "The FSM applies a change set only with the approval of its author",
    "!Secrets stay on the device",
    "The value of a join token goes to a file of the user (0600); the CLI and TUI show it after the approval",
    "Display names hidden unless -show names",
    "!Tested",
    "VM test mcp: a JSON-RPC client on stdio; rebase of a conflict",
], size=13)

# 5f More lighthouses
s = new_slide("More server nodes and lighthouses", "Phase 1 → Phase 3 (0.6)")
box(s, MARGIN, BODY_TOP, Inches(5.9), Inches(0.8), ["Phase 1: one lighthouse",
    "the Nebula of the server node"], fill=CORAL_LIGHT, line=CORAL, size=16)
add_text(s, MARGIN, BODY_TOP + Inches(1.0), Inches(5.9), Inches(4.4), [
    "Each device has the server node in static_host_map and in lighthouse.hosts.",
    "Tunnels continue when the lighthouse is down (G1). New tunnels need it.",
    "Magrathea makes the Nebula config of each host. A lighthouse that you add by hand is not in these configs.",
    "The profile flag lighthouse exists in the state, but Phase 1 does not use it yet.",
    "!Since release 0.6: each server node is a lighthouse.",
], size=15)
box(s, Inches(6.9), BODY_TOP, Inches(5.83), Inches(0.8), ["Phase 3: each server node is a lighthouse",
    "magrathea server + magrathea nebula on each"], fill=TEAL_LIGHT, line=TEAL, size=16)
add_text(s, Inches(6.9), BODY_TOP + Inches(1.0), Inches(5.83), Inches(4.4), [
    "A new node joins with a signed invitation; the manifest gets its key and CA.",
    "Each node: own CA, own SQLite replica, own lighthouse and relay.",
    "Agents get all nodes in static_host_map, lighthouse.hosts and the API endpoints.",
    "Raft: 3 or 5 voters, more non-voters. Renewals from any one node (G2).",
    "Later: lighthouses and relays without Magrathea through the profile flags lighthouse and relay.",
], size=15)

# 6 PKI
s = new_slide("PKI: one CA for each node", "ADR-0006")
root = box(s, Inches(1.2), BODY_TOP + Inches(0.1), Inches(4.0), Inches(0.9),
           ["Offline root key (default on)", "signs the cluster manifest"], fill=CORAL_LIGHT, line=CORAL, size=15)
for i, ca in enumerate(["CA_A", "CA_B", "CA_C"]):
    x = Inches(0.6) + i * Inches(1.8)
    box(s, x, BODY_TOP + Inches(1.7), Inches(1.5), Inches(0.7), [ca, f"node {ca[-1]}"], size=14)
    arrow(s, Inches(3.2), BODY_TOP + Inches(1.05), x + Inches(0.75), BODY_TOP + Inches(1.65), color=CORAL)
box(s, Inches(0.6), BODY_TOP + Inches(3.0), Inches(5.1), Inches(0.75),
    ["CA bundle on each host", "trusts CA_A + CA_B + CA_C"], fill=WHITE, line=NAVY, size=15)
for i in range(3):
    x = Inches(0.6) + i * Inches(1.8) + Inches(0.75)
    arrow(s, x, BODY_TOP + Inches(2.45), x, BODY_TOP + Inches(2.95), color=TEAL)
add_text(s, Inches(6.4), BODY_TOP, Inches(6.4), Inches(5.3), [
    "Nebula has no intermediate CAs. But it can trust more than one CA.",
    "Each node has its own CA. The CA key never leaves the node.",
    "Each node issues certificates alone: no shared secret, no quorum.",
    "A server node signs its own certificate (30 days) and renews it itself.",
    "If an attacker gets access to a node, remove only that CA from the bundle.",
    "The offline root signs the cluster manifest. Without it: a majority of the voters signs.",
    "Policies use groups, not ca_name. Thus, they stay valid after a CA change.",
], size=17)

# 7 Certificate lifecycle
s = new_slide("Certificate lifecycle and outage budget", "ADR-0007")
table(s, MARGIN, BODY_TOP, Inches(6.6), ["Certificate", "Lifetime", "Groups"], [
    ["!Bootstrap", "long (default 90 days)", "only mg:bootstrap → only the Magrathea API"],
    ["!Operational", "B + renewal interval", "the real groups of the device"],
], [1.6, 2.0, 3.6], size=14, row_h=0.6)
add_text(s, MARGIN, BODY_TOP + Inches(2.1), Inches(6.6), Inches(3.2), [
    "Both certificates use the same key and the same Nebula IP.",
    "The agent renews at 1/4 of the lifetime (up to 5 % earlier, at random).",
    "Fallback 1: bootstrap certificate. Fallback 2: public HTTPS, signed with the device key.",
    "Immediate revocation: pki.blocklist.",
    "Confirmation limit: at least 1 hour for user devices; no certificate after the due time.",
], size=16)
add_text(s, Inches(7.6), BODY_TOP, Inches(5.1), Inches(0.5), ["!The admin sets the outage budget B"],
         size=18, bullets=False)
box(s, Inches(7.6), BODY_TOP + Inches(0.55), Inches(5.1), Inches(1.05),
    ["L = B + M + R   (M: 2 min fallback margin)", "R = 1/4 of L   →   the fleet operates for ≥ B without any Magrathea node"],
    fill=WHITE, line=NAVY, size=16)
table(s, Inches(7.6), BODY_TOP + Inches(1.9), Inches(5.1), ["Profile", "B (default)", "L"], [
    ["laptop, phone", "1 day", "32 hours"],
    ["server", "3 days", "4 days"],
    ["Magrathea node", "22 days", "30 days, self-issued"],
], [2.2, 1.5, 1.4], size=14, row_h=0.5)

# 8 Distributed state
s = new_slide("Distributed state: what needs quorum", "ADR-0008")
table(s, MARGIN, BODY_TOP, Inches(8.0), ["Operation", "Quorum?", "Without quorum"], [
    ["Renewal, configuration, CA bundle", "!no", "local replica (data can be old)"],
    ["Renewal of server and lighthouse", "!no", "local CA"],
    ["Enrollment: profile token, OIDC", "!no", "IP pool lease + local counters"],
    ["Enrollment: single-use user token", "yes", "clear error message"],
    ["Admin changes", "yes", "read-only UI, 'cluster degraded'"],
    ["Immediate revocation", "yes (commit)", "revoke --local on the node"],
], [3.4, 1.4, 3.2], size=14, row_h=0.55,
      highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT})
add_text(s, Inches(8.95), BODY_TOP, Inches(3.8), Inches(5.3), [
    "!hashicorp/raft + SQLite",
    "The Raft log has typed domain commands, not SQL.",
    "Each node applies them to its local SQLite.",
    "One node = cluster with one voter.",
    "Non-voters renew, but do not change the quorum.",
    "recover --from-local after a permanent loss of quorum.",
    "Fallback: embedded etcd.",
], size=15)

# 9 Onboarding
s = new_slide("Onboarding", "plans/03")
table(s, MARGIN, BODY_TOP, Inches(6.0), ["Channel", "Typical use"], [
    ["QR code", "phones; headless machines"],
    ["Join file (.mgjoin)", "MDM, scripts, USB stick"],
    ["Join link = QR code (one HTTPS URL)", "invitation; works without the app"],
    ["Domain (.well-known)", "self-service for an organization"],
    ["OIDC (browser / device flow)", "organizations with SSO"],
], [2.8, 3.2], size=14, row_h=0.5)
add_text(s, MARGIN, BODY_TOP + Inches(3.2), Inches(6.0), Inches(2), [
    "All channels use one join descriptor.",
    "The device makes its key. The private key never leaves the device.",
    "User tokens and profile tokens. Magrathea keeps only a hash.",
], size=15)
table(s, Inches(7.0), BODY_TOP, Inches(5.73), ["Approval mode", "Result"], [
    ["auto", "active, with the groups of owner or profile"],
    ["auto-restricted", "active, restricted groups for N days"],
    ["holding", "quarantined: only Magrathea"],
    ["approval", "pending: an approver gets a message"],
    ["deny", "recorded, nothing issued"],
], [1.9, 3.8], size=14, row_h=0.5)
add_text(s, Inches(7.0), BODY_TOP + Inches(3.2), Inches(5.73), Inches(2), [
    "Set the mode on each token, OIDC rule or profile.",
    "A pending device finds its approval automatically.",
    "'Add device' on a known device makes a QR code.",
], size=15)

# 8b Join link
s = new_slide("Join link: with or without Magrathea installed", "ADR-0019")
box(s, MARGIN, BODY_TOP, W - 2 * MARGIN, Inches(0.65),
    ["https://join.example.org/j#v1.<descriptor + token>   –   the same URL is in the QR code"],
    fill=WHITE, line=NAVY, size=16)
top = BODY_TOP + Inches(1.05)
box(s, MARGIN, top + Inches(0.9), Inches(2.4), Inches(0.9), ["User opens link", "click or QR scan"],
    fill=SAND_LIGHT, line=SAND, size=15)
branches = [
    ("App installed (Android)", "\"Continue in app\" opens the app with the full link", TEAL_LIGHT, TEAL),
    ("Not installed: Android", "landing page → F-Droid / APK → 'Continue in app'", TEAL_LIGHT, TEAL),
    ("Not installed: desktop", "landing page → install steps → magrathea join '<link>'", TEAL_LIGHT, TEAL),
]
bx = MARGIN + Inches(3.3)
for i, (a, b, f, l) in enumerate(branches):
    yy = top + i * Inches(0.95)
    box(s, bx, yy, Inches(4.2), Inches(0.8), [a, b], fill=f, line=l, size=14)
    arrow(s, MARGIN + Inches(2.45), top + Inches(1.35), bx - Inches(0.05), yy + Inches(0.4), color=NAVY)
box(s, bx + Inches(4.6), top + Inches(0.75), Inches(3.75), Inches(1.2),
    ["Confirmation screen", "organization, network, effects (DNS, exit node). Never automatic."],
    fill=CORAL_LIGHT, line=CORAL, size=15)
for i in range(3):
    arrow(s, bx + Inches(4.25), top + i * Inches(0.95) + Inches(0.4), bx + Inches(4.55), top + Inches(1.35),
          color=NAVY)
add_text(s, MARGIN, top + Inches(3.05), W - 2 * MARGIN, Inches(1.6), [
    "The token is in the URL fragment (#). Servers, logs, proxies and link previews do not see it.",
    "The landing page is static. Each node supplies it. A GET never consumes a token.",
    "No deferred deep link through app stores: the store does not get the token.",
], size=15)

# 9a DNS and routing
s = new_slide("DNS and routing", "ADR-0015, ADR-0016")
add_text(s, MARGIN, BODY_TOP, Inches(5.9), Inches(5.3), [
    "!DNS",
    "Overlay zone, for example acme.internal: device and admin records.",
    "Each Magrathea node answers from its local replica.",
    "The agent stub resolver has a local cache. Names resolve when no node is reachable.",
    "Modes: split (default), full, off.",
    "Answers only from the Nebula IPs of known DNS hosts.",
    "!Subnet gateways",
    "Route = CIDR + gateways. The CIDR is in the certificate of the gateway.",
    "Policy: allow from group:dev to route:office-lan tcp/443. The gateway enforces it.",
], size=15)
add_text(s, Inches(6.9), BODY_TOP, Inches(5.9), Inches(0.5), ["!Exit nodes (0.0.0.0/0, ::/0)"],
         size=15, bullets=False)
table(s, Inches(6.9), BODY_TOP + Inches(0.5), Inches(5.83), ["Mode", "Effect"], [
    ["off", "no exit node"],
    ["optional", "the user selects an exit node or none"],
    ["default-on", "on; the user can turn it off"],
    ["required", "on; locked in the UI (compliance, not security)"],
], [1.6, 4.2], size=13, row_h=0.45)
add_text(s, Inches(6.9), BODY_TOP + Inches(2.9), Inches(5.83), Inches(2.4), [
    "Settings: allow local network (default on), kill switch (default: off for default-on, on for required).",
    "The agent must prevent routing loops (fwmark, excludeRoute). Phase 0 spike.",
    "Policy: allow from group:remote to exit:eu-1 any.",
], size=15)

# 9b Client settings
s = new_slide("Client settings and user overrides", "ADR-0014, ADR-0017")
layers = ["network", "profile / group", "device", "user override"]
for i, name in enumerate(layers):
    x = MARGIN + i * Inches(3.1)
    fill, line = (SAND_LIGHT, SAND) if i == 3 else (TEAL_LIGHT, TEAL)
    box(s, x, BODY_TOP, Inches(2.6), Inches(0.7), [name], fill=fill, line=line, size=16)
    if i < 3:
        arrow(s, x + Inches(2.65), BODY_TOP + Inches(0.35), x + Inches(3.05), BODY_TOP + Inches(0.35), color=NAVY)
table(s, MARGIN, BODY_TOP + Inches(1.05), Inches(6.6), ["Override rule", "Meaning"], [
    ["simple", "normal UI (for example, select an exit node)"],
    ["advanced", "only in advanced mode (off by default, with a warning)"],
    ["locked", "not in the UI; compliance, not security"],
    ["never", "certificates, CA bundle, blocklist, lighthouses, inbound firewall"],
], [1.6, 5.0], size=13, row_h=0.48)
add_text(s, MARGIN, BODY_TOP + Inches(3.6), Inches(6.6), Inches(1.8), [
    "The UI shows 'custom settings' and a button to remove all overrides.",
    "The agent reports its effective settings (informational only).",
    "MDM as a source of settings: later investigation (ADR-0018).",
], size=14)
callout(s, Inches(7.7), BODY_TOP + Inches(1.05), Inches(5.0), Inches(2.6),
        "Security does not depend on the client",
        "Each control is on a host that the client does not control: the certificate, the inbound firewall of "
        "the destination or the gateway, the blocklist on other hosts, the server checks.\n\n"
        "Thus, an override can only make the device of the user less convenient. It cannot give access.",
        fill=CORAL_LIGHT, line=CORAL, size=15)

# 9c MCP server
s = new_slide("MCP server", "ADR-0020")
table(s, MARGIN, BODY_TOP, Inches(7.2), ["Tool class", "Examples", "Approval"], [
    ["!Read", "devices, policy, expiry, cluster health, audit log", "none"],
    ["!Analyze", "can A reach B on tcp/22? simulate a change", "none"],
    ["!Propose", "policy, groups, routes, revoke, join token", "review in a Magrathea UI"],
    ["!Debug", "state, logs of a client in debug mode", "client opt-in"],
    ["!Never", "keys, tokens, approve, enable debug mode", "not available"],
], [1.3, 3.9, 2.0], size=13, row_h=0.55,
      highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: SAND_LIGHT, 4: CORAL_LIGHT})
add_text(s, MARGIN, BODY_TOP + Inches(3.5), Inches(7.2), Inches(1.9), [
    "stdio: magrathea mcp, magrathea mcp --local (own device).",
    "Streamable HTTP: /mcp on each node, only through Nebula by default, OAuth 2.1.",
    "Official Go SDK. Tools come from the API definition.",
], size=15)
callout(s, Inches(8.2), BODY_TOP, Inches(4.53), Inches(3.9),
        "The MCP server offers what the user can do",
        "A session has the permissions of its user, or fewer. The user can make the scope smaller.\n\n"
        "Prompt injection: data from the network can try to control the AI. Thus, MCP can only propose. A human "
        "approves the diff that Magrathea calculates, not a summary from the AI.\n\n"
        "No approval through MCP elicitation: Magrathea cannot trust the UI of the AI tool.",
        fill=TEAL_LIGHT, line=TEAL, size=14)

# 9d Change review
s = new_slide("Change proposals, review and revisions", "ADR-0021")
states = [("draft", GREY_LIGHT, GREY), ("proposed", SAND_LIGHT, SAND), ("approved", TEAL_LIGHT, TEAL),
          ("applied = revision N+1", TEAL_LIGHT, TEAL)]
for i, (name, f, l) in enumerate(states):
    x = MARGIN + i * Inches(3.1)
    box(s, x, BODY_TOP, Inches(2.6) if i < 3 else Inches(2.9), Inches(0.65), [name], fill=f, line=l, size=15)
    if i < 3:
        arrow(s, x + Inches(2.65), BODY_TOP + Inches(0.33), x + Inches(3.05), BODY_TOP + Inches(0.33), color=NAVY)
add_text(s, MARGIN, BODY_TOP + Inches(0.8), W - 2 * MARGIN, Inches(0.4),
         ["Each change from each frontend (TUI, web GUI, app, CLI, MCP) is a change set. Other states: rejected, expired, conflict → rebase."],
         size=13, color=GREY, bullets=False)
table(s, MARGIN, BODY_TOP + Inches(1.35), Inches(6.6), ["Risk class", "Default approval"], [
    ["low", "self-approval"],
    ["medium", "self-approval + step-up (WebAuthn)"],
    ["high", "step-up; four-eyes with ≥ 2 admins"],
    ["critical (CA, nodes, RBAC)", "four-eyes + step-up (+ offline root)"],
], [2.6, 4.0], size=13, row_h=0.48)
add_text(s, Inches(7.6), BODY_TOP + Inches(1.35), Inches(5.13), Inches(4.0), [
    "!Review shows",
    "the diff in the policy language",
    "the reachability diff from the compiler",
    "affected hosts and new certificates",
    "the origin: user, frontend, MCP client",
    "!Revisions",
    "hash chain: old revisions cannot change unseen",
    "rollback = a new change set",
    "export as YAML (backup, Git)",
], size=14)

# 9e Debug mode
s = new_slide("Debug mode", "ADR-0022")
add_text(s, MARGIN, BODY_TOP, Inches(6.0), Inches(5.3), [
    "!Clients in a running network (opt-in)",
    "The user of the device enables it. An admin can only request it.",
    "Service devices: the admin can enable it, if the profile permits it.",
    "Time limit: default 4 hours, maximum 7 days.",
    "Scope: state, network, logs, metrics.",
    "Read-only. Never keys, tokens, traffic content or remote commands.",
    "Uses the existing agent connection. No new inbound rule.",
    "The client shows each query. The server records it in the audit log.",
], size=15)
add_text(s, Inches(6.9), BODY_TOP, Inches(5.83), Inches(5.3), [
    "!Development",
    "Devshell run-cluster: test cluster in namespaces or NixOS VMs.",
    "MCP connects to all nodes and agents.",
    "Server: Raft state, replication lag, IP leases, compiler output.",
    "Agent: certificates, config generations, host map, tunnels, routes, DNS cache, logs.",
    "!Dev builds only",
    "Build tag dev: apply changes without review on a dev network. Release builds do not contain this code.",
], size=15)

# 9f Monitoring
s = new_slide("Monitoring", "ADR-0023")
table(s, MARGIN, BODY_TOP, Inches(6.6), ["Signal", "How"], [
    ["!Prometheus", "Phase 1: node 127.0.0.1:9464 (optional token), agent 127.0.0.1:9465. Later: Nebula IP + mg:monitoring, Nebula stats"],
    ["!Logs", "Phase 1: log/slog, JSON or text, journald; audit log separate. 0.6: ring buffer, OTLP"],
    ["!OpenTelemetry", "0.6: OTLP traces and logs of the nodes. Later: trace context agent → server → leader"],
    ["!Health", "/healthz, /readyz on the metrics port and on the API port (Phase 1)"],
], [1.6, 5.0], size=13, row_h=0.75)
add_text(s, MARGIN, BODY_TOP + Inches(3.95), Inches(6.6), Inches(1.5), [
    "Exporters never block. Each node exports itself.",
    "No secrets; no names or emails in labels by default.",
    "User devices: metrics on 127.0.0.1; remote access only in debug mode.",
], size=14)
box(s, Inches(7.5), BODY_TOP, Inches(5.23), Inches(2.3),
    ["magrathea monitor (admin workstation)",
     "serve: Prometheus of all nodes on 127.0.0.1:9464, service discovery, OTLP forwarding",
     "logs / traces: tail all nodes, with filters",
     "top: live summary in the terminal"],
    fill=WHITE, line=NAVY, size=15, align=PP_ALIGN.LEFT)
add_text(s, Inches(7.5), BODY_TOP + Inches(2.55), Inches(5.23), Inches(2.8), [
    "Release 0.6. Uses the admin session through Nebula, like magrathea mcp.",
    "Continues when a node is not reachable.",
    "We supply Grafana dashboards and alert rules.",
    "nix run .#monitoring-stack: local Prometheus, Grafana, Loki, Tempo.",
], size=14)

# 10 Resilience
s = new_slide("Resilience: the guarantees of Nebula", "plans/08")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["#", "Guarantee", "Mechanism in Magrathea"], [
    ["G1", "Tunnels continue without lighthouses and without Magrathea", "Never in the packet path. Two processes (ADR-0009)."],
    ["G2", "One node is sufficient", "One CA for each node. Local replica."],
    ["G3", "Partitions operate alone", "Renewals AP. Only admin writes CP."],
    ["G4", "Total outage of Magrathea", "Outage budget B. Servers renew themselves."],
    ["G5", "Start without network", "Last-known-good state. Nebula starts first."],
    ["G6", "No lighthouse, no DNS", "Server nodes in static_host_map and the endpoint cache."],
    ["G7", "A central error must not stop the fleet", "Invariants, rollback in the agent, canary rollout."],
    ["G8", "Permanent loss of nodes or quorum", "Non-voters, recover --from-local."],
], [0.6, 5.0, 6.4], size=14, row_h=0.5)
add_text(s, MARGIN, BODY_TOP + Inches(4.75), W - 2 * MARGIN, Inches(0.6), [
    "NixOS VM tests (local check): one node done – outage for B, kill -9 agent, restart, offline > L, clock ±30 min. "
    "More nodes: Phase 3."],
    size=14, color=GREY, bullets=False)

# 11 Security (1/2)
s = new_slide("Security (1/2): infrastructure", "always on the agenda")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Threat", "Countermeasure", "State"], [
    ["Attacker gets access to a node / CA key", "One CA for each node (0.6); keys in a signer process, encrypted; CA and key rotation (0.14). Later: TPM/HSM.", "0.14 ✓"],
    ["Unauthorized node joins the cluster", "Signed cluster manifest with a version (offline root by default).", "Phase 1 ✓"],
    ["Compromised node forges admin changes", "Change sets signed by users; the FSM verifies them (ADR-0027). Snapshots: checkpoints attested by the voters (ADR-0042).", "0.13 ✓"],
    ["One compromised node misleads devices", "Agents check a second node, a typed allowlist, freshness of the voters (ADR-0043).", "0.14 ✓"],
    ["False API caller", "Request signature with the device key, replay check, overlay source check.", "Phase 1 ✓"],
    ["Admin error or stolen admin account", "Revisions, rollback, audit, TOTP; risk classes, four-eyes, step-up (0.2); passkeys (0.12).", "0.12 ✓"],
    ["Change of the audit history", "Hash chain of the revisions.", "Phase 1 ✓"],
    ["Supply chain", "Reproducible Nix builds, minisign (Phase 1). cosign, SLSA, SBOM later.", "partly"],
    ["Attack on the public endpoint", "Only enrollment + agent API. Rate limits, delays, alerts.", "Phase 1 ✓"],
    ["Isolated node issues to revoked devices", "After max_replica_staleness = B, the node stops all renewals.", "Phase 3 ✓"],
    ["Telemetry leaks data", "Metrics only on 127.0.0.1, optional token; no secrets, no names in labels.", "Phase 1 ✓"],
], [3.6, 6.8, 1.4], size=13, row_h=0.44)

# 11b Security (2/2)
s = new_slide("Security (2/2): clients, users and AI", "always on the agenda")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Threat", "Countermeasure", "State"], [
    ["Stolen device", "Short lifetime, suspend, revoke + blocklist (Phase 1). Later: key in TPM / Keystore.", "Phase 1 ✓"],
    ["Leaked join token", "Hash only, expiry, uses, rate limits, audit (Phase 1). URL fragment: Phase 7.", "Phase 1 ✓"],
    ["Join link from an attacker", "Confirmation with the network fingerprint in the CLI. Never automatic.", "Phase 1 ✓"],
    ["Malicious client or user override", "No control on the client: certificates, gateways, other hosts (ADR-0014).", "accepted"],
    ["False DNS answers in the overlay", "The agent answers the zone itself, from the signed configuration.", "0.4 ✓"],
    ["Prompt injection through MCP", "MCP only proposes. A human approves the diff, with a step-up for this change set (0.13).", "0.13 ✓"],
    ["Secrets go to the LLM provider", "Keys and tokens never go through MCP. Admin can hide fields.", "accepted"],
    ["Abuse of the debug mode", "Opt-in by the user, time limit, read-only, visible queries, audit log.", "accepted"],
    ["Device with only a bootstrap certificate", "Only the agent API (server check) and the API port (firewall).", "Phase 1 ✓"],
], [3.6, 6.8, 1.4], size=13, row_h=0.5)

# 12 Ease of use
s = new_slide("Ease of use", "always on the agenda")
left = [
    "!For users",
    "Scan one QR code: it installs Magrathea or joins. Done in less than one minute.",
    "No manual certificate work. Renewal is automatic.",
    "The client shows its state, for example 'approval by IT is necessary'.",
    "'Add device' from a known device.",
    "Simple mode by default. Advanced mode only after a warning.",
    "Names instead of IPs: device.acme.internal.",
    "Ask an AI tool: 'why can my laptop not reach the NAS?'",
    "Packages for each platform: Nix, Homebrew, Scoop, F-Droid, OCI.",
]
right = [
    "!For admins",
    "One location for users, devices, groups and policies.",
    "Policies with selectors (group:, user:, device:, route:, exit:), not IP lists.",
    "Central DNS, subnet gateways and exit nodes.",
    "Each change shows its real effects. Rollback is one step.",
    "One command shows metrics and logs of all servers.",
    "Approval modes and a holding zone for new devices.",
    "Invariants prevent a lockout. Rollback is automatic.",
    "Start with one node. Add a node with one command.",
    "Same API for TUI, web GUI and Android app.",
]
add_text(s, MARGIN, BODY_TOP, Inches(5.8), Inches(5.3), left, size=15)
add_text(s, Inches(6.9), BODY_TOP, Inches(5.8), Inches(5.3), right, size=15)

# 13 Build and distribution
s = new_slide("Platforms, build and distribution", "ADR-0005, 0010–0013")
add_text(s, MARGIN, BODY_TOP, Inches(4.6), Inches(5.3), [
    "!Nix flake",
    "flake-parts, numtide/devshell, local pre-push hook",
    "Static Go binary (no cgo). The same binary in all formats.",
    "check: tests, lint, NixOS VM tests, release build.",
    "Release: 11 Linux tarballs, SHA256SUMS, minisign.",
    "!Not used",
    "AppImage, Flatpak, Snap: no system service, no TUN.",
    "DMG: only for a later macOS .app.",
], size=15)
order = [("1", "Linux"), ("2", "Android"), ("3", "macOS, Windows, BSD")]
for i, (n, name) in enumerate(order):
    box(s, Inches(5.5) + i * Inches(2.45), BODY_TOP, Inches(2.3), Inches(0.75), [f"Platform stage {n}", name],
        fill=CORAL_LIGHT if n == "1" else TEAL_LIGHT, line=CORAL if n == "1" else TEAL, size=14)
table(s, Inches(5.5), BODY_TOP + Inches(1.0), Inches(7.23), ["Channel stage", "Channels"], [
    ["!now (v0.1.1)", "local release: tarballs with contrib/ (systemd), flake + NixOS module"],
    ["!start (GitHub)", "GitHub Releases, flake + cache, OCI (ghcr.io), Homebrew tap, Scoop, F-Droid (own + main), APK"],
    ["!later", "hosted deb/rpm/apk repositories (service), AUR, nixpkgs, homebrew-core, FreeBSD ports"],
    ["!delayed: purchase", "notarized macOS .pkg, signed MSI + winget, Google Play, iOS"],
], [1.6, 5.6], size=13, row_h=0.7,
      highlight={0: CORAL_LIGHT, 1: TEAL_LIGHT, 3: SAND_LIGHT})

# 14 Trade-offs
s = new_slide("Trade-offs and deficiencies", "what we accept")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Trade-off / deficiency", "Effect", "Mitigation"], [
    ["Outage budget against revocation speed", "Expiry revokes only after days", "blocklist for urgent cases"],
    ["Online CAs on many nodes", "Larger attack surface than an offline Nebula CA", "one CA for each node, offline root, TPM later"],
    ["Renewals without quorum (AP)", "Isolated node can renew a revoked device", "max_replica_staleness, revoke --local"],
    ["Admin writes need quorum", "No changes during a large outage", "the fleet continues to operate"],
    ["Central configuration", "One error can go to all hosts", "invariants, rollback, canary (G7)"],
    ["Go instead of Rust", "Weaker type and memory safety", "linters, fuzzing, tests"],
    ["Own Raft state machine", "More code to test", "NixOS VM tests; etcd as fallback"],
    ["Delayed platforms", "Warnings on macOS/Windows; no iOS, no Play", "Homebrew, Scoop, F-Droid"],
    ["Nebula assumptions not verified", "The design can change", "Phase 0 spikes"],
    ["Locked settings are not enforceable", "A modified client can ignore them", "controls on gateways and hosts (ADR-0014)"],
    ["DNS and routing for each OS", "Much platform-specific code", "interfaces; Linux and Android first"],
    ["Review for all changes", "More steps for admins", "risk classes; low risk = one step"],
    ["MCP data goes to an LLM provider", "Network data leaves the organization", "no secrets; field hiding; local LLM possible"],
], [3.8, 4.3, 3.9], size=12, row_h=0.37)

# 5e7 More server nodes
s = new_slide("More server nodes: release 0.6", "Phase 3, plan 23")
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Area", "Release 0.6"], [
    ["Cluster", "Raft over mTLS on the API port; writes forwarded; voters and non-voters"],
    ["Join", "prepare-join on the new host, node add (critical, root key), join complete"],
    ["Manifest", "signed by the root, or by the voters after the approvals"],
    ["Clients", "agents, CLI, TUI and MCP use all nodes (pins of the manifest)"],
    ["Logins", "voters are credential nodes; a new credential key after a removal"],
    ["Upgrades", "feature gate: a new command only when all nodes support it"],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    "!Without quorum",
    "Renewals from the replica until max_replica_staleness",
    "Enrollment with a profile token from the IP pool lease; replay later",
    "revoke -local; server recover after the loss of the voters",
    "!Safety",
    "Staged rollout: canaries first (more than 20 hosts)",
    "Certificate checks: content and the tunnels against the issue logs",
    "!Monitoring",
    "magrathea monitor logs|traces|top|serve; alert rules; OTLP export",
    "!Tested",
    "VM test cluster: 3 nodes, a partition 2/1, the loss of 2 voters",
], size=13)

# 5e8 Routing
s = new_slide("Routing: release 0.7", "Phase 4, plan 24")
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Area", "Release 0.7"], [
    ["Routes", "a site network through gateways; route:<name> in the policy"],
    ["Gateway", "local_cidr rules; NAT; new connections from the site blocked"],
    ["Exit nodes", "exit:<name> gives the public ranges only (ADR-0027)"],
    ["Offers", "profile or group: off, optional, default-on, required"],
    ["Device", "magrathea exit use; full tunnel with so_mark; kill switch"],
    ["Review", "high; warns about devices of users and the groups of a site"],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    "!Decisions (101–104)",
    "Two releases: 0.7 routing, 0.8 settings and DNS full",
    "Each device can be a gateway; the review shows the groups of the site",
    "Routing changes: risk high",
    "The admin offers, the user selects (CLI and TUI)",
    "!Also",
    "A new group gives a new certificate at once",
    "!Tested",
    "VM test routing: NAT, site block, two gateways, exit node, kill switch",
], size=13)

# 5e9 Client settings
s = new_slide("Client settings: release 0.8", "Phase 4, plan 24, ADR-0017")
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Area", "Release 0.8"], [
    ["Layers", "network → profile/group (priority) → device → user"],
    ["Rules", "simple, advanced (advanced mode), locked"],
    ["Settings", "exit node, DNS mode and servers, routes, MTU, log level"],
    ["DNS full", "all names to the stub resolver; it forwards to the admin servers"],
    ["Posture", "effective settings and overrides, replicated; custom settings"],
    ["Admin", "magrathea admin setting; MCP list_settings, propose_setting"],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    "!Decisions (105–110)",
    "A first set of settings; relays later",
    "Exit offers are the profile/group layer",
    "Group conflicts: explicit priority, review warns",
    "DNS full: the admin writes the rule; review warns",
    "Posture replicated; advanced mode per device",
    "!Tested",
    "VM test settings: locked, advanced, DNS full, lock removes overrides",
], size=13)

# 5e10 Unmanaged Nebula clients
s = new_slide("Unmanaged Nebula clients: release 0.9", "plan 25, ADR-0036")
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", "Release 0.9"], [
    ["Gate", "off by default; on: certificates of 1 to 90 days (critical)"],
    ["Way 1", "the device makes the key; the CLI shows QR codes, writes nebula.yml"],
    ["Way 2", "-make-key: nebula.yml with the key inline (0600), a warning"],
    ["Certificate", "add or renew (high): the nodes issue it in the next hour"],
    ["Enforcement", "on the managed hosts; a revocation blocks the device"],
    ["Views", "\"unmanaged\" in the device list, the TUI and MCP"],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    "!Decisions (111–115)",
    "Only behind a gate of the network",
    "Default 30 days, at most 90 days",
    "The admin enters the public key (token flow: idea 12)",
    "Both ways; nebula.yml for the Nebula CLI",
    "Release 0.9, before Android",
    "!Limits",
    "No DNS, settings or exit selection on the device",
    "No new revocations or policy changes without a renewal",
    "!Tested",
    "VM test unmanaged: the Nebula of nixpkgs, both ways, renewal, revocation",
], size=13)

s = new_slide('Server nodes as participants: releases 0.9.2 and 0.9.4', 'plan 26, ADR-0037')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Releases 0.9.2, 0.9.4'], [
    ['Policy', 'node:<name> as a source and a destination (0.9.2)'],
    ['Names', 'devices and server nodes share the names (a gate)'],
    ['Groups', 'groups of users and of nodes, in the certificates (0.9.2)'],
    ['DNS', 'the overlay DNS on the host of the node (0.9.4)'],
    ['Views', 'the nodes in the device list, the TUI and MCP (kind node)'],
    ['Outbound', 'strict outbound rules, also for a node'],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Decisions (116–119)',
    'A server node is a host of the network (ADR-0037)',
    'A grant to a server node is high: a node has a CA key',
    'The admin gives groups to nodes, as to devices',
    '!Tested',
    'VM test dns (a group of the node in its certificate, the DNS on the node)',
], size=13)

s = new_slide('Gateways and exit nodes on server nodes: release 0.9.5', 'plan 27, ADR-0038')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.9.5'], [
    ['Gate', 'a gate of the network, off by default; on: critical'],
    ['Gateway', 'a route with a server node as the gateway (critical)'],
    ['Exit node', 'an exit node on a server node (critical)'],
    ['Node', 'routing.json on the node: NAT, forwarding, the site block'],
    ['Frontends', 'CLI, TUI and MCP (propose_route, propose_exit_node)'],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Decisions (120–123)',
    'Only behind a gate of the network',
    'Constrained node CAs (IDEA-0004) are not a condition',
    'Risk class critical for each such route or exit node',
    '!Why a gate',
    'A node that forwards traffic has a larger attack surface, and it has a CA key',
    '!Tested',
    'VM test node-routing (with the gate, and without it refused)',
], size=13)

s = new_slide('The Android client: release 0.10', 'Phase 5, plan 28, ADR-0039')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.10'], [
    ['Core', 'the Go core (gomobile): Nebula in the process, the client library'],
    ['Key', 'the signing key in the Android Keystore (P-256, a gate)'],
    ['Join', 'a QR code (MGJ1:) or a join file'],
    ['Network', 'VpnService; the DNS of the zone in the TUN; exit nodes'],
    ['App', 'This device, the exit node, the settings, the account'],
    ['Delivery', 'a signed APK; F-Droid metadata (draft)'],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Decisions (124–129)',
    'The client only; Android 13 (API 33) and later',
    'The device key in the Keystore: P-256 (no Ed25519 there)',
    'Exit node: the app itself is excluded from the VPN',
    '!Open',
    'The exit test on phones',
    '!Tested',
    'The emulator test in check: join, tunnel, operational certificate, a name of the zone',
], size=13)

s = new_slide('The local web GUI: release 0.11', 'Phase 6, plan 29, ADR-0041')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.11'], [
    ['Server', 'magrathea gui: 127.0.0.1 and ::1, a random port'],
    ['Pages', 'pages from the Go server; one small script; a strict CSP'],
    ['Start', 'a single-use secret (60 s) becomes the cookie'],
    ['Checks', 'the Host (DNS rebinding) and the Origin of each POST'],
    ['Content', 'This device, add device (QR code), the admin pages of the TUI'],
    ['Review', 'the review and the step-up of each change; the proposals'],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Decisions (131, 137)',
    'The pages come from the Go server (ADR-0041)',
    'All admin views and the client view of the TUI in 0.11',
    'The GUI adds no control: the node checks each request',
    '!Tested',
    'VM test gui: headless Chromium (Selenium): login, add device, approve, policy',
], size=13)

s = new_slide('Passkeys: release 0.12', 'Phase 6, plan 29')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.12'], [
    ['Login', 'a passkey alone (user verification required)'],
    ['Step-up', 'a passkey is also a step-up'],
    ['Register', 'in the web GUI, with a session and a step-up; a name'],
    ['CLI', 'magrathea login -webauthn (through the local GUI)'],
    ['Policy', 'auth.methods; auth.step_up.critical any or webauthn'],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Decisions (133, 138–140)',
    'RP ID localhost: weaker than a real domain, much stronger than TOTP',
    'Password and TOTP stay on: the first credentials, the fallback',
    'Passkeys on Android: Phase 7 (with the public domain)',
    '!Tested',
    'VM test gui with the virtual authenticator of WebDriver',
], size=13)

s = new_slide('Security fixes: release 0.13', 'plan 30, ADR-0042')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.13'], [
    ['State machine', 'total: a bad entry is rejected; it does not stop the nodes (F15)'],
    ['Snapshots', 'checkpoints attested by a majority of the voters (F16)'],
    ['Users', 'the devices of a disabled user are suspended; any is reserved'],
    ['Decisions', 'owner or admin, step-up; reading needs a role'],
    ['Local', 'up without links; GUI cookie on a random path; settings group'],
    ['AI', 'the approval of an MCP proposal needs a factor for it'],
    ['Checks', 'golangci-lint, govulncheck, fuzzing in check'],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!The review of 0.11.0',
    '46 findings: 3 high, 24 medium, 19 low',
    '0.13: groups A and B; 0.14: groups C, D, E',
    'New checks need all nodes (feature gates)',
    '!Found on the way',
    'The restore allocated 1 GiB for 24 bytes: fixed',
    '!Tested',
    'Unit and fuzz tests; VM tests up-mode, gui, mcp, settings',
], size=13)

s = new_slide('Security fixes and backup: release 0.14', 'plan 30, ADR-0043 to ADR-0050')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.14'], [
    ['Agents', 'a second node agrees; typed allowlist; freshness of the voters'],
    ['Entries', 'each node entry is sealed; enrollment needs a token proof'],
    ['Root', 'offline root on the admin machine; detached signing'],
    ['Node keys', 'CA rotation; identity and vote keys; short-lived TLS keys'],
    ['Signer', 'the keys in a separate process, encrypted; systemd sandbox'],
    ['Audit', 'hash chain, retention, export: syslog and OTLP'],
    ['Backup', 'encrypted to age recipients; restore with new credentials'],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT, 7: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Decisions (148–155, 162–165)',
    'A restore needs the offline root and a majority of attestations',
    'A restore makes new credentials: users set them again (ADR-0050)',
    'Devices find the restored node through the manifest chain',
    '!Also',
    'Shell completion; magrathea docs; docs for the AI tool',
    '!Tested',
    'VM tests cluster (CA and key rotation) and restore',
], size=13)

s = new_slide('Migration of a plain Nebula network: release 0.15', 'plan 31, ADR-0051')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.15'], [
    ['Relays', 'only on the server nodes that the admin selects'],
    ['Addresses', 'a fixed address in a token; replace a revoked device'],
    ['Routes', 'a local network wins over the route (metric)'],
    ['Port', 'listen.port and the advertised address of a port forward'],
    ['Exit DNS', 'all names to dns.servers while an exit node is in use'],
    ['Join', 'declarative: NixOS joinFile, magrathea install -join-file'],
    ['Endpoints', 'new endpoints of a node, the old ones for an overlap'],
], [1.3, 5.0], size=12, row_h=0.55, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT, 7: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Found by the VM tests',
    'A gateway with new networks kept the old ones in the tunnels',
    'A route replaced the route of the local network',
    'Join files kept the old endpoints of a node',
    '!The gate',
    'The base features are those of 0.15.0; each new one has its gate',
    '!Tested',
    'VM tests relay, gateway-exit, local-route, declarative-join',
], size=13)

s = new_slide('All admin functions in the web GUI: release 0.16', 'plan 29, plan 23, plan 07')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.16'], [
    ['Daily work', 'DNS, routes, exit nodes, profiles and tokens, users, settings'],
    ['Changes', 'revisions with rollback; rebase of a change set in conflict'],
    ['Advanced', 'server nodes, cluster, authentication, unmanaged devices'],
    ['Offline root', 'the GUI shows the CLI command with -root-key'],
    ['Device features', 'a quota (90 %), a notice, a grace period (10 days)'],
    ['Leases', 'a token address in a lease; at most 1/8 of the free addresses'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Ease of use, not a control',
    'The server nodes check each change, from each frontend (ADR-0014)',
    '!Device features',
    'Old devices show the date; the alert fires 3 days before; the time of the voters ends the grace period',
    '!Tested',
    'VM tests gui (each page), token-address (a /24 with .254), upgrade-v0.15.0',
], size=13)

s = new_slide('Debug mode, auto-restricted, Android admin: release 0.17', 'plan 29')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.17'], [
    ['Debug mode', 'the user turns it on: scopes, at most 7 days, signed by the device key'],
    ['Debugger', 'a role that only an owner gives; queries through the state'],
    ['MCP', 'debug tools; only with the consent of the user of the device'],
    ['auto-restricted', 'active at once, only mg:new-device until the promotion'],
    ['Android admin', 'add device (QR), the devices that wait, the proposals'],
    ['Remove a user', 'a tombstone; devices revoked; the login is free again'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Read-only',
    'State, network, logs, metrics; never keys, tokens or traffic; no commands',
    '!Untrusted data',
    'The answers come from the device (ADR-0014); each query is in the audit log',
    '!Tested',
    'VM tests debug-mode, auto-restricted; the Go core of the app',
], size=13)

s = new_slide('Signer with voter-signed entitlements: release 0.18', 'plan 30, ADR-0052')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.18'], [
    ['Entitlements', 'the voters sign what each device may get'],
    ['Signer guard', 'issues only with a majority of the voters'],
    ['Issue log', 'numbered lines, signed by the node key'],
    ['Anomalies', 'the cluster finds a certificate that is not in a log'],
    ['Switch', 'in the manifest: admin node entitlements on'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Threat',
    'One compromised server process can not mint certificates',
    '!Limit',
    'Needs two or more voters; root on a node still has its CA key',
    '!Tested',
    'VM tests e2e-basic, upgrade-v0.17.0',
], size=13)

s = new_slide('Which devices are connected: release 0.19', 'plan 33')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.19'], [
    ['Presence', '"online via n1" or "seen 3h ago"'],
    ['Source', 'the tunnels and the long-polls that the nodes see'],
    ['Versions', 'the agent and node versions, the feature gate'],
    ['Frontends', 'CLI, TUI, web GUI, MCP, Android'],
    ['Privacy', 'only the newest time; the admins can turn it off'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Question 206',
    'Visible as the device list: read roles see all, users their own',
    '!Tested',
    'VM test presence',
], size=13)

s = new_slide('Hardening after the maturity review: release 0.20', 'plan 30, question 207')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.20'], [
    ['Root key', 'a backup of the offline root key'],
    ['Users', 'a security page for users'],
    ['SBOM', 'CycloneDX for each release'],
    ['fuzz-long', 'each fuzz target for a long time (outside check)'],
    ['Chaos', 'a chaos VM test (outside check)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Long tests',
    'The owner runs fuzz-long and vm-test chaos every few releases',
    '!Tested',
    'check; the long tests by hand',
], size=13)

s = new_slide('OIDC: release 0.21', 'Phase 7, plan 32, ADR-0053, ADR-0055')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.21'], [
    ['IdPs', 'the credential nodes are the OIDC client'],
    ['Login', 'loopback, device grant; step-up with auth_time'],
    ['Enrollment', 'join with the IdP; the first login makes the user'],
    ['Identity rules', 'CEL: deny, groups, the mode and profile of a device'],
    ['Liveness', 'a refresher; a lapse suspends the devices'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Roles',
    'Roles come only from Magrathea, never from the IdP',
    '!Tested',
    'VM test oidc with Keycloak',
], size=13)

s = new_slide('The edge: release 0.22', 'Phase 7, plan 32, ADR-0054')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.22'], [
    ['Edge', 'an optional public component, least access'],
    ['Relay', 'the nodes poll it (pull); signed by node keys'],
    ['Discovery', 'magrathea join example.org; .well-known'],
    ['OIDC', 'the web flow and back-channel logout through it'],
    ['TLS', 'files, proxy or ACME; a Helm chart'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Trust',
    'The edge sees the requests in transit; it holds no keys of the network',
    '!Tested',
    'VM test edge with Pebble',
], size=13)

s = new_slide('SCIM 2.0: release 0.23', 'Phase 7 ends, plan 32')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.23'], [
    ['Users', 'the IdP creates and deactivates OIDC users'],
    ['Groups', 'SCIM groups are candidates until an admin adopts them'],
    ['Brake', 'mass deactivations wait for a human'],
    ['Critical groups', 'each membership is a proposal'],
    ['Edge', 'SCIM only through the edge, with a token'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Never',
    'SCIM never gives a role or changes the policy',
    '!Tested',
    'VM test edge with a SCIM client',
], size=13)

s = new_slide('Security fixes: releases 0.23.1 and 0.24', 'plan 30, ADR-0057')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Releases 0.23.1 and 0.24'], [
    ['0.23.1', 'debug consent, SCIM sessions and PATCH order, logout by sub'],
    ['0.23.1 edge', 'no SCIM token over the relay; queue quota; HSTS'],
    ['0.24 signer', 'no legacy mode; own clock; lifetimes of the voters'],
    ['0.24 OIDC', 'the roles wait on a new OIDC device (role-waits)'],
    ['0.24 codes', '8-digit verification code; one-voter warning'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Source',
    'Two AI-made assessments of 2026-12-01 (not an independent audit)',
    '!Update',
    'The edge first, then the nodes',
    '!Tested',
    'check; unit tests with each fix',
], size=13)

s = new_slide('The topology view: release 0.25', 'plan 34, ADR-0056')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.25'], [
    ['This device', 'each tunnel: direct or via a relay (status -peers)'],
    ['Topology', 'a drawing: nodes, groups, gateways, exit nodes'],
    ['Path', 'permitted or not, with the lines of the policy'],
    ['Live paths', 'the nodes report theirs; devices only when on'],
    ['Frontends', 'CLI, TUI, web GUI, MCP'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Privacy',
    'The reports of the devices are off by default; off deletes them',
    '!Tested',
    'VM test relay (via n1, the reports)',
], size=13)

s = new_slide('Security fixes: releases 0.25.1 and 0.26', 'plan 30, ADR-0058')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Releases 0.25.1 and 0.26'], [
    ['0.25.1 paths', 'known hosts; a row limit; the switch in the config'],
    ['0.26 edge', 'only the credential nodes in the manifest (S-10)'],
    ['0.26 join', 'the join text from stdin, not in ps (S-19)'],
    ['0.26 OIDC', 'HTTPS endpoints; -oidc-public-only (S-20)'],
    ['0.26 more', 'SCIM pages in SQL; Android 64 KiB; gosec in lint'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!After the update',
    'magrathea admin node credential-roles (one time)',
    '!Also',
    'A change from a foreign device fails at once, with the reason',
    '!Tested',
    'check; the upgrade test from v0.25.1',
], size=13)

s = new_slide('The live paths as a graph: release 0.27', 'plan 34, ADR-0056')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.27'], [
    ['Graph', 'the live paths of the network as a drawing (level 4)'],
    ['Device tables', 'a filter by the state'],
    ['Other users', 'a device of another user: read-only'],
    ['Android', 'connect also after an expired certificate'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Frontends',
    'CLI, TUI, web GUI',
    '!Tested',
    'check; the VM test relay',
], size=13)

s = new_slide('Idle limits and direct paths: release 0.28', 'plans 35 and 36, ADR-0059, ADR-0060')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.28'], [
    ['Idle limit', 'no renewal after 30 days without a login (user devices)'],
    ['Confirmation', 'a login or an admin confirms the device again'],
    ['Service devices', 'admin device confirm-idle (admin or approver)'],
    ['Direct paths', 'hole punching on, punchy.delay 0s; relays as fallback'],
    ['Close a tunnel', 'tunnel close <peer>|-all; Reconnect in TUI, GUI, Android'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Why',
    'A lost device stops by itself; a relay is not the normal path',
    '!Tested',
    'VM test direct-paths; unit tests of the limits',
], size=13)

s = new_slide('The desktop app: release 0.29', 'plan 37, ADR-0061')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.29'], [
    ['Tray', 'magrathea tray: an icon in pure Go (D-Bus, no cgo)'],
    ['Events', 'notifications: approvals, expiry, a rolled-back config'],
    ['Window', 'the local web GUI, a single-use link per "Open"'],
    ['Menu', 'exit node, reconnect all, log in, proposals'],
    ['NixOS', 'services.magrathea.tray.enable (magrathea-users)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Platform',
    'Linux first; other platforms in Phase 8',
    '!Tested',
    'VM test tray (a fake desktop on a session bus)',
], size=13)

s = new_slide('Security fixes: 0.29.1 and 0.30', 'plan 30, SR-2026-12-02')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Releases 0.29.1 and 0.30'], [
    ['0.29.1 idle', 'the idle check on each path that issues (S-23)'],
    ['0.29.1 signer', 'no import into a signer with keys (S-24)'],
    ['0.30 OIDC, debug', 'lapses, debug consent and clock offset (S-25..S-28)'],
    ['0.30 edge', 'rate limits; back-channel logout places (S-29, S-30)'],
    ['0.30 more', 'Helm image tag, tray privacy, docs (S-31..S-44)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!The round',
    'The first run of the skill security-round: 2 high, 8 medium, 12 low',
    '!Verdict',
    'home lab (no change)',
    '!Tested',
    'check; a failing test first for each fix',
], size=13)

s = new_slide('Hardening, onboarding: 0.31 and 0.32', 'plans 38, 40, ADR-0062–0065')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Releases 0.31 and 0.32'], [
    ['Device keys', 'encrypted in systemd credentials (TPM or host)'],
    ['Old voters', 'a guard after a recovery; the node stops its Raft'],
    ['Edge', 'more replicas share the requests (Helm, k3s)'],
    ['Onboarding', 'one engine: CLI, TUI (0.31); GUI, tray, Android (0.32)'],
    ['QR codes', 'invitations, tokens and the edge landing page'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security',
    'SR-2026-12-02b: 3 high, 10 medium, 11 low, all fixed',
    '!Join without root',
    'The members of magrathea-users',
    '!Tested',
    'VM tests device-keys, cluster, edge-k3s, edge, tui, gui, tray',
], size=13)

s = new_slide('Switch, Forget, webhooks: release 0.33', 'plan 41, ADR-0066–0070')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.33'], [
    ['Switch', 'connected / disconnected; the admin can forbid it'],
    ['Forget network', 'self-revocation signed by the device key; then delete'],
    ['Webhooks', 'HMAC-signed events; URL and secret sealed'],
    ['Minimal agent', 'magrathea-agent: only the agent and local commands'],
    ['Polkit', 'decides the calls of the agent socket'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Also',
    'Runbooks for the alerts (doc/admin/runbooks.md)',
    '!Security',
    'SR-2026-12-03: 1 high, 6 medium, 16 low, all fixed; incident response 3',
    '!Tested',
    'VM tests switch, forget, webhook, agent-minimal, polkit',
], size=13)

s = new_slide('Patches and Linux packages: 0.33.1 to 0.34', 'plan 42, ADR-0071, SR-2026-12-04')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Releases 0.33.1, 0.33.2 and 0.34'], [
    ['0.33.1 Android', 'OIDC login in the background; the QR scanner reads invitations'],
    ['0.33.2 devices', 'the device list after the removal of a user'],
    ['0.34 packages', 'deb (Debian 13, Ubuntu 24.04), rpm (Fedora 43), apk (Alpine)'],
    ['0.34 Android', 'shows "Always-on VPN" and "Block connections without VPN"'],
    ['0.34 GUI', 'the review of the web GUI: messages, review page, phones'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Also',
    'magrathea install refuses a device without polkit',
    '!Security',
    'SR-2026-12-04: 1 high, 10 medium, 6 low, all fixed (S-92: the approval signs the reviewed body)',
    '!Tested',
    'VM tests pkg and pkg-alpine (Debian, Ubuntu, Fedora, Alpine images); the GUI gallery',
], size=13)

s = new_slide('Consent documents, web GUI in the app: 0.35', 'plans 46, 47, ADR-0076, 0077')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Releases 0.35 and 0.35.1'], [
    ['Documents', 'terms of use and notices; signed acceptances, audited'],
    ['The gate', 'a notice, a grace period, then restricted'],
    ['Web GUI in app', 'the admin pages on Android; loopback, single-use link'],
    ['Packages', 'the desktop files and the packages in the signed release'],
    ['0.35.1 Android', 'the app reports its version, not "dev"'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Also',
    'The phone reports its kill switch; the admins see it',
    '!Security',
    'SR-2026-12-04b: 1 high, 7 medium, 12 low, all fixed (S-111 to S-130)',
    '!Tested',
    'VM test consent; the emulator test of the web GUI in the app',
], size=13)

s = new_slide('NetworkManager, MCP parity, IdP users: 0.36', 'plan 42, ADR-0072, SR-2026-12-05')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.36'], [
    ['NM plugin', 'connect and disconnect in the network menu of the desktop'],
    ['MCP parity', 'all information of the other frontends, not the sensitive fields'],
    ['IdP users', 'no password and TOTP of Magrathea (oidc.local_credentials)'],
    ['Android', 'the login with an IdP in a Custom Tab'],
    ['Fix', 'the tray no longer blocks the agent socket of its user'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Also',
    'The tray adds the NetworkManager connection for its user',
    '!Security',
    'SR-2026-12-05: 1 high, 2 medium, 11 low, all fixed',
    '!Tested',
    'VM test of the NetworkManager plugin; the parity test of MCP',
], size=13)

s = new_slide('Server packages, automatic backups: 0.37', 'plans 42, 44, ADR-0074, SR-2026-12-05b')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.37'], [
    ['Packages', 'magrathea-server and magrathea-edge, deb and rpm'],
    ['Backups', 'automatic, encrypted: the spool of the nodes, S3, WebDAV'],
    ['Owner rule', 'a second owner; 72 hours wait for a new remote target'],
    ['Verify', 'a signed header: backup verify without the age key'],
    ['Alerts', 'the check of a second node; alerts and webhooks'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Limits',
    'Two owners together can send the state to their target after the wait',
    '!Security',
    'SR-2026-12-05b: 2 high, 11 medium, 7 low; S-157 moved to 0.38',
    '!Tested',
    'VM tests on Debian 13, Ubuntu 24.04, Fedora 43 (SELinux); backups to S3 and WebDAV',
], size=13)

s = new_slide('GitHub, credential key, approvals: 0.38', 'plans 48, 50, ADR-0078, 0079')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.38'], [
    ['GitHub', 'private until the soft release; fast checks, Renovate, Scorecard'],
    ['S-157', 'secrets only to the credential key that the voters signed'],
    ['Approvals', 'the step-up, approvers and role for each risk class'],
    ['Ratchet', 'stronger at once; weaker waits 72 hours, each admin can cancel'],
    ['Guards', 'no lock-out: approvers and passkeys must stay available'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Also',
    'The frontends take the step-up from the requirement of the node',
    '!Security',
    'SR-2026-12-06: 2 high, 4 medium, 5 low; all fixed except S-175 (low, until the soft release)',
    '!Tested',
    'VM test governance (the approval table, a lowering, cancel); upgrade test from 0.37',
], size=13)

s = new_slide('macOS as a device: 0.39', 'plan 51, ADR-0080, 0081')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.39'], [
    ['Service', 'launchd daemon: the agent as _magrathea, Nebula as root'],
    ['Join', 'through the running agent; the tray or the CLI'],
    ['DNS', '/etc/resolver/<zone>; the stub resolver on port 15353'],
    ['Tray', 'the menu bar through purego (no cgo); a LaunchAgent'],
    ['Limits', 'no exit node, no kill switch; not signed by Apple'],
    ['Keys', 'plain files: the keychain stopped each update (ADR-0081)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Tests on the Mac',
    'A: the unit tests on the Mac (a Nix builder)',
    'B: as root, a test network on the Mac: install, join, ping, DNS, update, removal',
    'C: the owner in the desktop session: the tray, the join, the notifications',
    '!Found on the Mac',
    'The socket group, port 53, the second install, the keychain at an update',
    '!Next',
    'A Developer ID: the keychain, notarization; then the exit node (pf)',
], size=13)

s = new_slide('The patch releases 0.39.1 and 0.39.2', 'questions 409–411, 421')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.39.1 and 0.39.2'], [
    ['0.39.1', 'Raft without the pipeline: a deadlock of hashicorp/raft'],
    ['0.39.2', 'all findings of SR-2026-12-08 (S-177 to S-188)'],
    ['High', 'one node can not move the time of the state (S-177)'],
    ['High', 'TOTP steps only from a credential node (S-178)'],
    ['macOS', 'the stub port, the log, the SBOM, the folder of the binary'],
    ['Field test', 'the DNS of an exit node falls back; the reported addresses'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security',
    'SR-2026-12-08: 2 high, 5 medium, 5 low; all fixed in 0.39.2 (one gate)',
    '!The rule for node commands',
    'Each time and counter of a command of a node has a bound that one node can not set',
    '!Tested',
    'Each fix with a failing test first; the upgrade test from 0.39.1 and 0.39.2',
], size=13)

s = new_slide('Release 0.40: the network as a file, consent', 'plans 43, 47; ADR-0073, 0077, 0084')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.40'], [
    ['Config', 'export, plan, propose: the network as one YAML file'],
    ['Proposer', 'a CI job proposes; a human approves with a step-up'],
    ['Managed', 'a type changes only through its file, or break-glass'],
    ['Grants', 'debug grant; carrier grant and locks for each device'],
    ['Attest', 'roles, access review, break-glass reason, codes, backup keys'],
    ['NM', 'a sleep no longer turns the switch off (ADR-0084)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security',
    'SR-2026-12-09: 2 high, 13 medium, 11 low; SR-2026-12-09b: 16 medium, 12 low; all fixed in 0.40',
    '!Gates',
    'The new state rules act when all server nodes have 0.40; the device grants wait for their first document',
    '!Tested',
    'VM tests config, governance, nm-plugin, gateway-exit; the upgrade test from 0.39.2',
], size=13)

s = new_slide('The patch release 0.40.1: usability', 'questions 426–434')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.40.1'], [
    ['Method', 'UI/UX principles first, 6 reviews, 83 findings, all verified'],
    ['Tray', 'a stable menu in groups; the exit nodes after a late agent'],
    ['TUI', 'help and keys; the connection first; D asks first'],
    ['Web GUI', 'Advanced with contents and collapsible sections'],
    ['CLI', '-h everywhere, help <cmd>, -version, one rule for questions'],
    ['Docs', 'short sentences; search_documentation, docs search'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Scope',
    'Usability only: no new state rules, no new wire formats; one exception: the search in the documentation',
    '!Decisions of the owner',
    'Advanced collapses; the state first; "Reconnect" everywhere; no new icons; the debug notice stays a choice',
    '!Android too',
    'The guided join survives a rotation; the same terms as the tray and the web GUI',
], size=13)

s = new_slide('Release 0.41: the host integration', 'plan 54; questions 431, 436 to 441')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.41'], [
    ['Firewall', 'modes managed, protect, off for a gateway or an exit node'],
    ['Diagnosis', 'a warning when another firewall drops; codes only to the network'],
    ['Hooks', 'local scripts of root at the events of the agent (magrathea-hooks)'],
    ['S-243', 'forwarding of other interfaces: drop, -forward-other permits it'],
    ['NixOS', 'the services run the new binary after a switch (q436)'],
    ['CLI', 'an admin change needs a terminal or -yes; exit code 3 = proposed'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Owner decisions',
    'Mode off is a choice of the host admin (an ADR-0002 conflict, written down); the network can not set the mode or start a hook',
    '!Security round SR-2026-12-10',
    '7 medium, 10 low (S-244 to S-260); all fixed in 0.41 except S-256 and S-260 (backlog)',
    '!Not in 0.41',
    'The packet loss to the exit node (IDEA-0045); hosts that are not Linux (question 442)',
], size=13)

s = new_slide('Release 0.42: ready for the public repository', 'plan 48 §6; questions 444 to 446')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Part", 'Release 0.42'], [
    ['Repositories', 'signed apt and dnf repositories on GitHub Pages; a Homebrew tap'],
    ['Licenses', 'magrathea licenses, THIRD_PARTY_NOTICES, Licenses in the app'],
    ['Privacy', 'doc/privacy.md: no data to the project; downloads from GitHub'],
    ['Contributions', 'DCO sign-off; neutral host names; example.org'],
    ['S-261 (high)', 'the risk class of a document change from the state before it'],
    ['S-264', 'forget and the removal release the kill switch and the full tunnel'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-12',
    '1 high, 11 medium, 7 low (S-261 to S-279); all fixed in 0.42 except S-273 (backlog); a security release with the gate check/fixes-0.42',
    '!Accepted risk (question 446)',
    'The repository metadata has no end of validity: who can write gh-pages can serve an older signed state',
    '!Next',
    'The owner: the GPG key, the release, the public repository; then the installation test from the public channels',
], size=13)

s = new_slide('Release 0.43: each function in each frontend', 'plan 55; questions 447 to 450')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Frontend", 'Release 0.43'], [
    ['Web GUI', 'all admin and device functions: documents, config as a file, Monitor, settings'],
    ['MCP', 'proposes each change, except its guard rails (roles, auth, trust, secrets, backups)'],
    ['TUI', 'the command palette (:) from the CLI; views Monitor, Debug, Documents, Config, Settings'],
    ['Test', 'TestFrontendParity: each CLI command has its place or an exception with a reason'],
    ['S-280 (high)', 'at most 10 open proposals of a user; an expiry of at most 30 days'],
    ['S-282', 'the enable of a user with a role is high (four-eyes)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-13',
    '2 high, 5 medium, 7 low (S-280 to S-293); all fixed in 0.43 except S-291 (backlog); a security release with the gate check/fixes-0.43',
    '!Only in the CLI',
    'The host commands, the offline root key, the keys of unmanaged devices, passkeys in the TUI (doc/frontends.md)',
    '!Next',
    'The soft release: the installation test from the public channels',
], size=13)

s = new_slide('Release 0.44: macOS gaps and the backlog', 'plan 51 §5; questions 451 to 453')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.44'], [
    ['macOS join', '-idp, -device, -web, -request go through the agent (also each magrathea-join)'],
    ['Local hooks', 'magrathea service -hooks: macOS (install -hooks) and Alpine'],
    ['Time Machine', 'install excludes /var/db/magrathea (the plain device keys)'],
    ['Backlog', 'S-175 github: input; S-273 one period for a confirmation; S-205 audit of a replace'],
    ['Tests', 'A-04 the reads of the role monitor; E-06 the places of the frontends table; gofmt'],
    ['Gate', 'check/fixes-0.44 (S-294, S-299)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-13b',
    'No critical, no high; 3 medium, 5 low (S-294 to S-301); all fixed in 0.44',
    '!Medium',
    'S-294 corrects the first fix of S-273; S-295 -accept-documents shows the texts; S-296 the hook input on a Mac',
    '!Next',
    'The soft release: the installation test from the public channels',
], size=13)

s = new_slide('Release 0.45: the soft release', 'plan 48 §6, plan 51 step m; question 454')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.45'], [
    ['Install test', 'apt, dnf on clean Debian, Ubuntu, Fedora; release files on Alpine; APK; Homebrew'],
    ['Repository', 'DCO check required; private vulnerability reports; rulesets'],
    ['Mac', 'the tray after install; the OIDC login with Safari; the GUI after a join'],
    ['Login page', 'a user of an IdP sees only the login that works'],
    ['Android', 'the web GUI inside the status bar and the camera cutout'],
    ['Gate', 'check/fixes-0.45 (S-302, S-303)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-13c',
    'No critical; 1 high, 3 medium, 10 low (S-302 to S-315); all fixed in 0.45',
    '!High and medium',
    'S-302 the limit of open proposals; S-303 the step-up of a proposer change set; S-304 GetChangeSet; S-305 the check of the channels',
    '!Next',
    'Windows as a device (plan 52); FreeBSD after it',
], size=13)

s = new_slide('Release 0.46: image, post-quantum backups, TUI v2', 'questions 455 to 459')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.46'], [
    ['Edge image', 'on ghcr.io; the digest signed with the release key; the chart pins it'],
    ['Backups', 'post-quantum age recipients (age1pq1…); X25519 refused for a new setting'],
    ['TUI', 'Bubble Tea, Bubbles, Lip Gloss v2; colors for a light or dark terminal'],
    ['Dependencies', 'all Go modules current; the old spike modules deleted'],
    ['Agent socket', 'a subordinate UID counts as its user (S-164)'],
    ['Gates', 'check/pq-backup; check/fixes-0.46 (S-316)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-14',
    'No critical; 1 high, 3 medium, 10 low, 1 info (S-316 to S-330); all fixed in 0.46',
    '!High and medium',
    'S-316 withdrawn proposals and a rate limit of change sets; S-317 the discovery texts; S-318 the debug data on a terminal; S-319 the chart needs the digest',
    '!Next',
    'Windows as a device (plan 52); FreeBSD after it',
], size=13)

s = new_slide('Release 0.47: Kubernetes Services', 'plan 56, ADR-0085, questions 460 to 476')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.47'], [
    ['Model', 'one device for each Service: an overlay address, a name in the zone, groups'],
    ['Cluster', 'pinned keys of the cluster, a profile, the scope of namespaces; critical'],
    ['Operator', 'publishes the Services with the ServiceAccount token; auto or approval'],
    ['Proxy', 'one pod for each Service; the user-space data path of Nebula, TCP only'],
    ['Chart', 'magrathea-k8s with NetworkPolicies; the image on ghcr.io, signed digest'],
    ['Frontends', 'CLI, web GUI, TUI, MCP; the network document (k8sClusters)'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security',
    'The groups of a cluster are destination-only; the signer attests each token (session, enrollment); no fetch of keys from a URL',
    'The round SR-2026-12-15: S-331 to S-360 fixed in 0.47 (plan 30)',
    '!Tested',
    'The VM test k8s-services with k3s; a symmetric NAT needs a relay',
    '!Next',
    'OpenBSD and FreeBSD (plan 57, ADR-0086); then Windows (plan 52)',
], size=13)

s = new_slide('Release 0.48: OpenBSD and FreeBSD', 'plan 57, ADR-0086, ADR-0087, questions 479 to 484')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.48'], [
    ['Device', 'rc.d service; the agent as _magrathea; pledge and unveil on OpenBSD'],
    ['Gateway', 'pf by the host admin: gateway rules -format pf, base rules, a hook'],
    ['DNS', 'the zone as a forward zone of the running unbound (port 15353)'],
    ['Server node', 'service -server: signer, server, Nebula; the wrapping key in a file'],
    ['Limits', 'no exit node in use, no kill switch; the keys are files; amd64 tested'],
    ['Tests', 'level A and B in VMs from Nix images (check-bsd), not in check'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-15b',
    'No critical, no high; 5 medium, 14 low, 2 info (S-361 to S-381); all fixed in 0.48',
    '!Medium',
    'S-361 the pf rules of an exit node; S-362 the pf hook fails closed; S-363 a BSD node as a gateway; S-364 no backup of the signer; S-365 the procedures of a BSD node',
    '!Next',
    'Windows as a device (plan 52)',
], size=13)

s = new_slide('Release 0.49: Windows as a device', 'plan 52, ADR-0082, ADR-0083, ADR-0088, questions 412 to 420, 485, 486')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.49'], [
    ['Install', 'magrathea install as administrator: two services; zips and Scoop'],
    ['Agent', 'NT SERVICE\\MagratheaAgent; a named pipe; the SID of each client'],
    ['Nebula', 'the service Magrathea (LocalSystem) with wintun; DNS by an NRPT rule'],
    ['Keys', 'DPAPI of the computer; secret files with a protected DACL'],
    ['Limits', 'a device only: no exit node, no kill switch, no server node'],
    ['Tests', 'level A, services and B in VMs from the ISO (Nix); level C by hand'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-17',
    'No critical, no high; 8 medium, 13 low (S-382 to S-402); all fixed in 0.49 except S-399 (backlog)',
    '!Medium',
    'S-382 the client rights on the pipe; S-383 the posture texts; S-384 the pipe name held; S-385 the Scoop update; S-386 the DACL of secret files; S-387 level C; S-388, S-389 the docs',
    '!Next',
    'The WireGuard bridge (plan 58, release 0.50)',
], size=13)

s = new_slide('Release 0.50: the WireGuard bridge', 'plan 58, ADR-0090, questions 493 to 498, 513')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.50'], [
    ['Peers', 'a phone or a computer with a standard WireGuard app, without an agent'],
    ['Bridge', 'own Nebula identity, network namespace and pool; on a Linux device or a server node'],
    ['Rights', 'offers for groups; wireguard:<bridge> in the policy; any never selects a peer'],
    ['Limits', 'lifetime, quota, approval, idle limit; no peer to peer, no exit node'],
    ['Frontends', 'CLI, web GUI, TUI, MCP; the wg-quick file with a QR code'],
    ['Also', 'S-291 the DNS stub on the Nebula interface; S-399 an admin pipe on Windows'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-18',
    'No critical; 4 high, 16 medium, 8 low (S-403 to S-430); all fixed in 0.50 except S-430 (backlog)',
    '!High',
    'S-403 the table in a released migration; S-405 the bridge certificate of an idle host; S-406 a peer did not end; S-407 the pool filled by add and revoke',
    '!Next',
    'Release 0.51: more names for a Kubernetes Service, typed attachments, services of a device (plans 59, 60, 61)',
], size=13)

s = new_slide('Release 0.51: names and services', 'plans 59 to 61, ADR-0091 to ADR-0093, questions 499 to 521')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.51'], [
    ['K8s names', 'more names for a Service, wildcards, the routes of the Gateway API, PROXY v2'],
    ['HTTPS', 'the recipe of a private CA with cert-manager; the VM test k8s-https'],
    ['Attachments', 'the CA certificate of the web sites in an announcement; checked by the agent'],
    ['Services', 'a service of a device with its own identity, name, address and groups'],
    ['Users', 'group offers, own, a lifetime, stop and start, the pre-approval, the tray'],
    ['Names', 'a login and a device, node or peer name exclude each other'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-19',
    'No critical; 1 high, 14 medium, 16 low (S-431 to S-461); all fixed in 0.51 except S-442 and S-443 (backlog)',
    '!High and medium',
    'S-431 a service on a host with a login name; S-432 no default backend; S-437 the proxies do not see the sockets; S-455 to S-459 the Kubernetes names',
    '!Next',
    'Release 0.52: the field finding on Android, diagnosis data, the identity of the caller for a service (plan 64)',
], size=13)

s = new_slide('Release 0.52: diagnosis and the caller', 'plan 64, ADR-0095, questions 534 to 545')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.52'], [
    ['Android', 'a local network more specific than a subnet route stays local (DNS of the Wi-Fi)'],
    ['Diagnosis', 'the routes, the underlay DNS and networks, the overlap warning, the lines of Nebula'],
    ['Caller', 'a unix socket backend gets the device, login and groups of each caller (PROXY v2)'],
    ['pkg/serviceid', 'a Go package without dependencies reads and checks the identity'],
    ['Backlog', 'S-430 the state of bridges and proxies; S-442; S-443'],
    ['VM tests', 'a binary without the documentation and a source without mobile/'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-22',
    'No critical; 2 high, 7 medium, 10 low (S-466 to S-484); all fixed in 0.52',
    '!High',
    'S-466 the seccomp filter of the proxy and io_uring; S-467 the debug grant names the new data (version 2)',
    '!Next',
    'Release 0.53: required diagnosis data, the reporting grant, the required debug grant (plan 65)',
], size=13)

s = new_slide('Release 0.53: required diagnosis data', 'plan 65, ADR-0096, questions 547 to 568')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.53'], [
    ['New tunnels', 'each device measures its first connects: time, path, tries, cause (status -peers)'],
    ['Reporting grant', 'a document of the data that devices send: classes, levels, retention, readers, MCP'],
    ['Reports', 'identified values only on the node that took them; anonymous statistics of each day'],
    ['Readers', 'a read ticket and an audit event; each user sees who read and who can read now'],
    ['Debug grant', 'required by owners; no end of a session or by the user; the voters sign each session'],
    ['Service device', 'an owner requests the reports; root on the host consents'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-23',
    'No critical; 2 high, 11 medium, 21 low (S-486 to S-519); S-486 to S-512 fixed in 0.53, S-513 to S-519 in the backlog',
    '!High',
    'S-486 one window of the statistics for each version; S-487 the text names the control of MCP, not a protection',
    '!Next',
    'Release 0.54: the identity of the caller in Kubernetes, the C library, usability round 2 (plans 66, 67)',
], size=13)

s = new_slide('Release 0.54: the caller in Kubernetes', 'plans 66, 67, ADR-0097, ADR-0098, questions 569 to 589')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.54'], [
    ['Kubernetes', 'a signed header of the proxy; the sidecar magrathea-serviceid verifies it for the backend'],
    ['Statement', 'the voters sign the key of each proxy; a namespace entry with identity= permits it'],
    ['C library', 'libmagrathea-serviceid for C and Python (glibc); the only binary with cgo'],
    ['Usability 2', 'one term, one error text and one exit code table in each frontend; -json for the CLI'],
    ['No server', 'the web GUI and the TUI show the local state when no server node answers'],
    ['GUI review', 'the review page, durations, tables at 1024 px and on a phone'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-25',
    'No critical; 1 high, 7 medium, 17 low (S-520 to S-544); all fixed in 0.54',
    '!High',
    'S-520 the pin of the sidecar is literal in the pod template, not from a ConfigMap',
    '!Next',
    'Release 0.55: the network access limit (plan 68)',
], size=13)

s = new_slide('Release 0.55: the network access limit', 'plan 68, ADR-0099, questions 590 to 606')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.55'], [
    ['Short limit', 'the confirmation limit of a user device: at least 1 hour; a layer for groups'],
    ['Certificate', 'no certificate of a device after the due time; the tunnels end then'],
    ['Users', '"Network access until 17:30. Log in to continue." in each frontend'],
    ['IdP', 'a fresh authentication: max_age, prompt=login; the node checks auth_time'],
    ['WireGuard', 'a peer ends with the network access; "Renew all my peers" with one step-up'],
    ['Live paths', 'no old relay when a device of the pair reports a direct tunnel'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-26',
    'No critical; 1 high, 7 medium, 18 low (S-545 to S-570); all fixed in 0.55',
    '!High',
    'S-545 a new IdP login gives a step-up only with a fresh auth_time',
    '!Upgrade',
    'All server nodes first; the gate check/session-limit starts the new rules',
    '!Next',
    'Release 0.56: the encrypted keys of the server process (plan 69)',
], size=13)

s = new_slide('Release 0.56: the encrypted server keys', 'plan 69, ADR-0100, questions 607 to 615')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.56'], [
    ['Server keys', 'the credential key, the share key, nebula.key: encrypted; wrapping keys in systemd credentials'],
    ['TPM', 'the seal with the TPM when the host has one (credential), else the host key (host); no PCR'],
    ['No downgrade', 'the first start encrypts the files; a binary of 0.55 or older stops'],
    ['up', 'nebula.log at most 5 MB, one old file in gzip; the new lines after a failed start'],
    ['serviceid', 'FileListener: the check on a socket of a systemd socket unit'],
    ['Diagrams', 'Mermaid in the docs; the check doc-diagrams renders each one'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT, 3: TEAL_LIGHT, 4: TEAL_LIGHT, 5: TEAL_LIGHT, 6: TEAL_LIGHT})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-26b',
    'No critical; 1 high, 5 medium, 9 low (S-574 to S-588); all fixed in 0.56',
    '!High',
    'S-574 a new credential key alone does not protect against an old copy: replace each credential node',
    '!Upgrade',
    'The server nodes one after the other; a backup first; no way back',
    '!Next',
    'Release 0.57: the fixes of the external assessment (plan 70)',
], size=13)

s = new_slide('Release 0.57: limits, and the signed identity', 'plans 70 and 71, ADR-0101, questions 616 to 622')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.57'], [
    ['API limits', 'a deadline for the body, a memory limit before the authentication, limits of the connections; the overlay has its own'],
    ['State', 'a certificate leaves the issue log 7 days after its end; metrics and alerts for the disk'],
    ['Devices', 'at most 20 devices for each user (default), also in a network that is there now'],
    ['Signed identity', 'a backend on a loopback TCP port gets the signed header, as in Kubernetes (signed:127.0.0.1:<port>)'],
    ['Verifier', 'the destination and the start are necessary for a loopback source; a header is valid once'],
    ['Operation', 'alerts and runbooks for the signer, the checkpoints and the overload of the API'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={i: TEAL_LIGHT for i in range(7)})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!External assessment of 2026-12-27',
    'S-589 (high): slow requests without credentials could use all the memory of a node',
    '!Security round SR-2026-12-28',
    'No critical; 2 high, 4 medium, 6 low (S-608 to S-619); all fixed in 0.57',
    '!High',
    'S-608 the connection limit could stop the other server nodes; S-609 revoked devices kept addresses',
    '!Upgrade',
    'All server nodes first; the gate check/fixes-0.57 starts the new rules',
    '!Next',
    'Release 0.58: dark services (plan 73)',
], size=13)

s = new_slide('Release 0.58: dark services', 'plans 73 and 74, ADR-0102, questions 624 to 638')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.58'], [
    ['Workload class', 'the instances of one application: each one a device with mg:service, the groups of its class, no outbound rule'],
    ['libmagrathea-embed', 'Nebula and the client in the process (C ABI, no root, no TUN, no agent); connections as socket pairs'],
    ['Enrollment', 'a class token (only its hash in the state) or a Kubernetes ServiceAccount token; the quorum; a key directory or memory'],
    ['Identity', 'one format of the identity of the caller on all transports (plan 74); accept gives it as JSON'],
    ['Operation', 'the shared name of a class, metrics, alerts, runbooks, the network document, all frontends'],
    ['Nebula', 'patch 0003: TCP keepalive for an accepted connection of the user-space stack'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={i: TEAL_LIGHT for i in range(7)})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-29',
    'No critical; 1 high, 12 medium, 17 low (S-622 to S-651); all fixed in 0.58',
    '!High',
    'S-622: one server node could answer a renewal with a false certificate; now each client checks it',
    '!Breaking',
    'The field service and "v" of the identity: update the backends first, then the server nodes',
    '!Next',
    'Release 0.59: the local diagnostic capture (plan 75)',
], size=13)

s = new_slide('Release 0.59: the local diagnostic capture', 'plan 75, ADR-0103, questions 640 to 646')
table(s, MARGIN, BODY_TOP, Inches(6.3), ["Topic", 'Release 0.59'], [
    ['Capture', 'the user of a device records much data into one file on the device, up to 24 hours; nothing to the server nodes'],
    ['Content', 'the log of the agent and of Nebula at debug, network events, DNS queries, new tunnels, snapshots, metrics'],
    ['Rights', 'start and export need the right of the settings; an admin can not start it; debug.capture deny (lockable)'],
    ['Frontends', 'CLI, web GUI of the device, TUI, the notice in status and the tray; Android with logcat at debug'],
    ['Limits', '64 MiB, rotation, crash repair, a restart goes on; never keys or the traffic'],
    ['Plan 74', 'the readers refuse "v":2; the agent reads only identity_name'],
], [1.5, 4.8], size=12, row_h=0.6, highlight={i: TEAL_LIGHT for i in range(6)})
add_text(s, Inches(7.1), BODY_TOP, Inches(5.63), Inches(5.4), [
    '!Security round SR-2026-12-29b',
    'No critical, no high; 4 medium, 9 low (S-652 to S-664); all fixed in 0.59',
    '!Medium',
    'Nebula debug lines only in the capture; the shared copy on Android; the revocation of an instance; the repair memory',
    '!Upgrade',
    'All server nodes first; the gate check/fixes-0.59; proxies with 0.58 before the backends of 0.59',
    '!Next',
    'Phase 9, hardening (plan 05); post-quantum (plans 62, 63) is parked',
], size=13)

# 15 Roadmap
s = new_slide("Roadmap", "plans/05")
phases = [
    ("0", "Spikes", "verify Nebula assumptions"),
    ("1", "One node", "Linux, CLI; replaces nebula-cert"),
    ("2", "Daily admin", "0.2 governance, 0.3 TUI, 0.4 DNS, 0.5 MCP"),
    ("3", "More nodes", "0.6 Raft cluster, CA per node, no-quorum mode"),
    ("4", "Routing", "0.7 gateways, exit nodes; 0.8 settings; 0.9–0.9.5 unmanaged, nodes"),
    ("5", "Android", "0.10 the Android client"),
    ("6", "Frontends", "0.11 web GUI, 0.12 passkeys, 0.16 GUI admin, 0.17 app, debug"),
    ("7", "Public + OIDC", "0.21 OIDC, 0.22 the edge, 0.23 SCIM"),
    ("8", "Other platforms", "8a Linux: 0.34–0.37 packages, 0.36 NM; 0.39 macOS ✓; 0.48 OpenBSD, FreeBSD ✓; 0.49 Windows ✓"),
    ("9", "Hardening", "TPM/HSM, external review"),
]
cols = 5
bw, bh = Inches(2.3), Inches(1.75)
gx = (W - 2 * MARGIN - cols * bw) / (cols - 1)
for i, (n, name, desc) in enumerate(phases):
    r, c = divmod(i, cols)
    x = MARGIN + c * (bw + gx)
    yy = BODY_TOP + Inches(0.1) + r * (bh + Inches(0.4))
    done = n in ("0", "1", "2", "3", "4", "5", "6", "7", "8")
    fill, line = (GREY_LIGHT, GREY) if done else ((CORAL_LIGHT, CORAL) if n == "9" else (TEAL_LIGHT, TEAL))
    box(s, x, yy, bw, bh, [f"Phase {n}" + (" ✓" if done else (" – next" if n == "9" else "")), name, desc],
        fill=fill, line=line, size=15)
add_text(s, MARGIN, BODY_TOP + Inches(4.4), W - 2 * MARGIN, Inches(0.9), [
    "Security (plan 30): 0.13, 0.14, 0.17.1, 0.18, 0.20, 0.23.1, 0.24, 0.25.1, 0.26, 0.30–0.38 ✓; a security round before each release since 0.39 (0.47 ✓ Kubernetes; 0.48 ✓ OpenBSD, FreeBSD; 0.49 ✓ Windows; 0.50 ✓ WireGuard bridge; 0.51 ✓ services of a device, SR-2026-12-19; 0.52 ✓ the identity of the caller, SR-2026-12-22; 0.53 ✓ required diagnosis data, SR-2026-12-23; 0.54 ✓ the caller in Kubernetes, SR-2026-12-25; 0.55 ✓ the network access limit, SR-2026-12-26; 0.56 ✓ the encrypted keys of the server process, SR-2026-12-26b; 0.57 ✓ the limits and the signed identity, SR-2026-12-28; 0.58 ✓ dark services, SR-2026-12-29; 0.59 ✓ the local diagnostic capture, SR-2026-12-29b). Next: Phase 9.",
    "Later: MDM investigation (ADR-0018). Delayed until purchase: notarized macOS .pkg, signed MSI + winget, Google Play, iOS (ADR-0011)."],
    size=13, color=GREY, bullets=False)

# 16 Decisions
s = new_slide("Decisions (ADRs)", "adr/")
rows = [
    ["0001", "Record architecture decisions", "Accepted"],
    ["0002", "Design priorities", "Accepted"],
    ["0003", "ASD-STE100 for documentation", "Accepted"],
    ["0004", "Go as the implementation language", "Accepted"],
    ["0005", "Nix flakes as the build tool", "Accepted"],
    ["0006", "One Nebula CA for each node", "Accepted"],
    ["0007", "Bootstrap + operational certificates, outage budget", "Accepted"],
    ["0008", "Storage: hashicorp/raft + SQLite", "Accepted"],
    ["0009", "Two processes: control plane and Nebula", "Accepted"],
    ["0010", "Package formats", "Accepted"],
    ["0011", "Delay platforms that need a purchase", "Accepted"],
    ["0012", "Hosted service for package repositories", "Accepted"],
    ["0013", "Order of platform support", "Accepted"],
    ["0014", "Security does not depend on the client", "Accepted"],
    ["0015", "DNS service in the Nebula network", "Accepted"],
    ["0016", "Routing: subnet gateways and exit nodes", "Accepted"],
    ["0017", "Client settings with user overrides", "Accepted"],
    ["0018", "MDM support at a later time", "Accepted"],
    ["0019", "One join URL for installation and onboarding", "Accepted"],
    ["0020", "Embedded MCP server", "Accepted"],
    ["0021", "Change proposals, versioned audited config", "Accepted"],
    ["0022", "Opt-in debug mode for clients", "Accepted"],
    ["0023", "Monitoring: Prometheus, logs, OTel", "Accepted"],
    ["0024", "Public web presence is optional", "Accepted"],
    ["0025", "Frontends in the binary", "Accepted"],
    ["0026", "Local users first, OIDC optional", "Accepted"],
    ["0027", "Security hardening of the concept", "Accepted"],
    ["0028", "Smaller phases", "Accepted"],
    ["0029", "License: MIT or Apache-2.0", "Accepted"],
    ["0030", "Order of the stage 3 platforms", "Superseded"],
    ["0031", "Ideas register", "Accepted"],
    ["0032", "Network tests in NixOS VMs", "Accepted"],
    ["0033", "Private development first, then GitHub", "Superseded"],
    ["0034", "Local checks; git hosting (now GitHub)", "Accepted"],
    ["0035", "Break-glass with the offline root", "Accepted"],
    ["0036", "Unmanaged Nebula clients behind a gate", "Accepted"],
    ["0037", "Server nodes are participants of the network", "Accepted"],
    ["0038", "Gateways and exit nodes on server nodes behind a gate", "Accepted"],
    ["0039", "Android client foundations", "Accepted"],
    ["0040", "Patches of Nebula in third_party", "Accepted"],
    ["0041", "Web GUI: pages from the Go server", "Accepted"],
    ["0042", "Snapshots: checkpoints attested by the voters", "Accepted"],
    ["0043", "Agents trust no single node", "Accepted"],
    ["0044", "Offline root on the admin machine, rotation", "Accepted"],
    ["0045", "CA keys in a separate signer process", "Superseded"],
    ["0046", "Encrypted backup of the state", "Accepted"],
    ["0047", "Automatic rotation of node CAs", "Accepted"],
    ["0048", "Identity key, vote key, short-lived TLS keys", "Accepted"],
    ["0049", "Signer with encrypted keys", "Accepted"],
    ["0050", "Restore makes new credentials", "Accepted"],
    ["0051", "Relays on selected server nodes", "Accepted"],
    ["0052", "Signer only with voter-signed entitlements", "Accepted"],
    ["0053", "Liveness of OIDC users, soft lapse", "Accepted"],
    ["0054", "The edge: least access, pull relay", "Accepted"],
    ["0055", "Identity rules with CEL", "Accepted"],
    ["0056", "Live paths: reports off by default", "Accepted"],
    ["0057", "Signer without legacy mode; OIDC roles wait", "Accepted"],
    ["0058", "The credential nodes in the manifest", "Accepted"],
    ["0059", "The idle limit and the confirmation limit of devices", "Accepted"],
    ["0060", "Direct paths first: hole punching", "Accepted"],
    ["0061", "The desktop app: a tray in pure Go", "Accepted"],
    ["0062", "Linux device keys in systemd credentials", "Accepted"],
    ["0063", "A guard against old voters after a recovery", "Accepted"],
    ["0064", "Edge replicas share the requests", "Accepted"],
    ["0065", "One guided onboarding engine; the right to join", "Accepted"],
    ["0066", "User switch and \"Forget network\"", "Accepted"],
    ["0067", "A minimal build of the agent", "Accepted"],
    ["0068", "Webhook notifications", "Accepted"],
    ["0069", "Polkit decides the agent socket calls", "Accepted"],
    ["0070", "Amendments after the review of plan 41", "Accepted"],
    ["0071", "Linux packages for end users", "Accepted"],
    ["0072", "The NetworkManager VPN plugin", "Accepted"],
    ["0073", "Declarative configuration, the proposer", "Accepted"],
    ["0074", "Automatic encrypted backups to targets", "Accepted"],
    ["0075", "OpenTofu provider as a second Go module", "Proposed"],
    ["0076", "The web GUI in the Android app", "Accepted"],
    ["0077", "Consent documents, debug grants", "Accepted"],
    ["0078", "The credential key in a statement of the voters", "Accepted"],
    ["0079", "Approval requirements as a ratchet", "Accepted"],
    ["0080", "macOS frameworks through purego", "Accepted"],
    ["0081", "macOS device keys as files", "Accepted"],
    ["0082", "Windows tests in VMs from a Nix image", "Accepted"],
    ["0083", "The security model of Windows", "Accepted"],
    ["0084", "NM deactivation does not switch the agent", "Accepted"],
    ["0085", "Kubernetes Services as devices of a cluster", "Accepted"],
    ["0086", "Order after macOS: OpenBSD, FreeBSD, Windows", "Accepted"],
    ["0087", "BSD tests in VMs from Nix images", "Accepted"],
    ["0088", "The agent socket of Windows: a named pipe", "Accepted"],
    ["0089", "Standard WireGuard clients through a bridge", "Superseded"],
    ["0090", "The WireGuard bridge with its own identity", "Accepted"],
    ["0091", "More names for a Kubernetes Service", "Accepted"],
    ["0092", "Typed attachments of documents", "Accepted"],
    ["0093", "Services of a device with their own identity", "Accepted"],
    ["0094", "Hybrid post-quantum in the formats", "Proposed"],
    ["0095", "The identity of the caller for a backend", "Accepted"],
    ["0096", "Required diagnosis data", "Accepted"],
    ["0097", "The identity of the caller in Kubernetes", "Accepted"],
    ["0098", "cgo only for the C ABI library", "Accepted"],
    ["0099", "The network access limit (user devices)", "Accepted"],
    ["0100", "The keys of the server process encrypted", "Accepted"],
    ["0101", "The signed identity for a device service", "Accepted"],
    ["0102", "Dark services as a C library", "Accepted"],
    ["0103", "A local diagnostic capture", "Accepted"],
]
ncol = 3
per = (len(rows) + ncol - 1) // ncol
col_w = (W - 2 * MARGIN - Inches(0.2) * (ncol - 1)) / ncol
for i in range(ncol):
    part = rows[i * per:(i + 1) * per]
    table(s, MARGIN + i * (col_w + Inches(0.2)), BODY_TOP, col_w, ["ADR", "Title", "Status"], part,
          [0.55, 2.6, 0.95], size=7, row_h=0.17, margin_tb=0.01,
          highlight={j: (TEAL_LIGHT if r[2] == "Accepted" else (CORAL_LIGHT if r[2] == "Proposed" else SAND_LIGHT))
                     for j, r in enumerate(part)})

# 17 Open questions
s = new_slide("Open questions", "plans/06")
add_text(s, MARGIN, BODY_TOP, Inches(5.9), Inches(5.3), [
    "!The conference field test (392–394)",
    "On the branch field-test (plan 49): the probe first.",
    "!The conntrack flaw of Nebula (130)",
    "A firewall reload does not stop a running flow when the next packet goes in the other direction "
    "(ADR-0040, patch 0001).",
    "Reported to Nebula by the owner (2026-12-13); the patch stays until a release of Nebula has a fix.",
], size=15)
add_text(s, Inches(6.9), BODY_TOP, Inches(5.9), Inches(5.3), [
    "!Open: questions 526 to 533 (post-quantum, parked)",
    "646 questions on main: the decisions are in the plans and in ADR-0001 to ADR-0103.",
    "The last one, 646: the findings of SR-2026-12-29b, all in 0.59.",
    "!Ideas",
    "The ideas in ideas/ are for a later time (ADR-0031); they do not change a decision.",
    "!Next",
    "Phase 9, hardening (plan 05).",
], size=15)

# 18 Current state
s = new_slide("Current state", DATE)
box(s, MARGIN, BODY_TOP, Inches(3.9), Inches(1.0), ["Phases 1 to 8", "releases 0.2 to 0.59"],
    fill=TEAL_LIGHT, line=TEAL, size=18)
add_text(s, MARGIN, BODY_TOP + Inches(1.1), Inches(5.9), Inches(4.3), [
    "!Done",
    "0.1–0.5: CA, Raft + SQLite, compiler, enrollment; governance, TUI, overlay DNS, MCP",
    "0.6–0.9.5: more server nodes, gateways and exit nodes, client settings, unmanaged clients",
    "0.10: Android; 0.11, 0.12, 0.16, 0.17: the web GUI, passkeys, all admin functions, debug mode",
    "0.13, 0.14, 0.17.1, 0.18, 0.20: security fixes, hardening; 0.14: backup; 0.15: migration",
    "0.19: presence; 0.21–0.23: OIDC, the edge, SCIM; 0.23.1, 0.24: the fixes of two assessments",
    "0.25: the topology view; 0.25.1: security fixes; 0.26: backlog, new designs; 0.27: live path graph",
    "0.28: idle limits, direct paths; 0.29: the desktop app; 0.30–0.32: hardening, guided onboarding",
    "0.34–0.37: Linux packages, consent documents, NM plugin, backups; 0.38: GitHub, approvals; 0.39: macOS",
    "0.33: the user switch, Forget network, webhooks, the minimal agent; 0.39.1, 0.39.2: Raft, SR-2026-12-08",
    "0.40: the network as a file, consent grants; 0.40.1: usability; 0.41: host firewall, hooks",
    "0.42: apt, dnf; 0.43: parity; 0.44: macOS join; 0.45: soft release; 0.46: ghcr.io; 0.47: k8s; 0.48: BSD; 0.49: Windows",
    "0.50: WireGuard bridge; 0.51: k8s names, HTTPS, attachments, services of a device",
    "0.52: the identity of the caller for a service, diagnosis data, the Android local networks",
    "0.53: new tunnels, the reporting and debug grants; 0.54: the caller in Kubernetes, the C library",
    "0.55: access limit; 0.56: server keys; 0.57: signed identity; 0.58: dark services; 0.59: capture",
    "VM tests, an Android emulator, a browser; signed tarballs, APK and edge image",
], size=9)
add_text(s, Inches(6.9), BODY_TOP, Inches(5.9), Inches(5.4), [
    "!Next steps",
    "0.45 was the soft release; 0.49: Windows; 0.52: the identity of the caller; 0.53: required diagnosis data; 0.54: the caller in Kubernetes; 0.55: the network access limit; 0.58: dark services; 0.59: the local diagnostic capture.",
    "Next: Phase 9, hardening (plan 05).",
    "Exit tests of the phases on real networks and phones; records in plan 14.",
    "!Limits now",
    "Linux, Android, macOS and Windows (devices, not signed), OpenBSD, FreeBSD; no independent security audit",
    "The repository is public since 0.42; the soft release is for friends and early users",
], size=14)

out = sys.argv[1] if len(sys.argv) > 1 else "magrathea.pptx"
prs.save(out)
print(f"wrote {out} ({_slide_no} slides)")
