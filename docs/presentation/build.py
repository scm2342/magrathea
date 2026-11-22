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

DATE = "2026-11-22"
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
             [f"Magrathea – concept – {DATE}"], size=10, color=GREY, bullets=False)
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
          header_fill=NAVY, zebra=GREY_LIGHT, highlight=None):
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
            cell.margin_top = cell.margin_bottom = Inches(0.04)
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
         ["Concept and plan", f"Status: draft – {DATE}"], size=18, color=WHITE, bullets=False)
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
        "• no single point of failure\n• onboarding in less than one minute\n• TUI, web GUI and Android app",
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
clients = [("magrathea agent", "+ nebula child process"), ("magrathea agent", "+ external nebula (distro)"),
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

# 6 PKI
s = new_slide("PKI: one CA for each node", "ADR-0006")
root = box(s, Inches(1.2), BODY_TOP + Inches(0.1), Inches(4.0), Inches(0.9),
           ["Offline root key", "signs the list of cluster members"], fill=CORAL_LIGHT, line=CORAL, size=15)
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
    "A server node signs its own certificate. It does not expire while the node runs.",
    "If an attacker gets access to a node, remove only that CA from the bundle.",
    "The offline root key is mandatory. Thus, an unauthorized node cannot join.",
    "Policies use groups, not ca_name. Thus, they stay valid after a CA change.",
], size=17)

# 7 Certificate lifecycle
s = new_slide("Certificate lifecycle and outage budget", "ADR-0007")
table(s, MARGIN, BODY_TOP, Inches(6.6), ["Certificate", "Lifetime", "Groups"], [
    ["!Bootstrap", "long (90–365 days)", "only mg:bootstrap → only the Magrathea API"],
    ["!Operational", "B + renewal interval", "the real groups of the device"],
], [1.6, 2.0, 3.6], size=14, row_h=0.6)
add_text(s, MARGIN, BODY_TOP + Inches(2.1), Inches(6.6), Inches(3.2), [
    "Both certificates use the same key and the same Nebula IP.",
    "The agent renews after 1/4 of the lifetime, with a random delay.",
    "Fallback 1: bootstrap certificate. Fallback 2: public HTTPS, signed with the device key.",
    "Immediate revocation: pki.blocklist.",
], size=16)
add_text(s, Inches(7.6), BODY_TOP, Inches(5.1), Inches(0.5), ["!The admin sets the outage budget B"],
         size=18, bullets=False)
box(s, Inches(7.6), BODY_TOP + Inches(0.55), Inches(5.1), Inches(1.05),
    ["L = B + R", "R = 1/4 of L   →   the fleet operates for ≥ B without any Magrathea node"],
    fill=WHITE, line=NAVY, size=16)
table(s, Inches(7.6), BODY_TOP + Inches(1.9), Inches(5.1), ["Profile", "B (default)", "L"], [
    ["laptop, phone", "3 days", "4 days"],
    ["server", "7 days", "≈ 9 days"],
    ["lighthouse, node", "no limit", "self-issued"],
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
    ["https://join.acme.org/j#v1.<descriptor + token>   –   the same URL is in the QR code"],
    fill=WHITE, line=NAVY, size=16)
top = BODY_TOP + Inches(1.05)
box(s, MARGIN, top + Inches(0.9), Inches(2.4), Inches(0.9), ["User opens link", "click or QR scan"],
    fill=SAND_LIGHT, line=SAND, size=15)
branches = [
    ("App installed (Android)", "App Link opens the app with the full URL", TEAL_LIGHT, TEAL),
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
    "The landing page is static. Each node supplies it and assetlinks.json. A GET never consumes a token.",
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
    "Settings: allow local network (default on), kill switch (default off).",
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
    ["!Prometheus", "/metrics on each server (Nebula IP, mg:monitoring, token); agent on 127.0.0.1; Nebula stats included"],
    ["!Logs", "log/slog, JSON or text, stdout/journald, OTLP; ring buffer on each node"],
    ["!OpenTelemetry", "OTLP traces, metrics, logs; trace context agent → server → leader"],
    ["!Health", "/healthz, /readyz"],
], [1.6, 5.0], size=13, row_h=0.75)
add_text(s, MARGIN, BODY_TOP + Inches(3.95), Inches(6.6), Inches(1.5), [
    "Exporters never block. Each node exports itself.",
    "No secrets; no names or emails in labels by default.",
    "User devices: only in debug mode.",
], size=14)
box(s, Inches(7.5), BODY_TOP, Inches(5.23), Inches(2.3),
    ["magrathea monitor (admin workstation)",
     "serve: Prometheus of all nodes on 127.0.0.1:9464, service discovery, OTLP forwarding",
     "logs / traces: tail all nodes, with filters",
     "top: live summary in the terminal"],
    fill=WHITE, line=NAVY, size=15, align=PP_ALIGN.LEFT)
add_text(s, Inches(7.5), BODY_TOP + Inches(2.55), Inches(5.23), Inches(2.8), [
    "Uses the admin session through Nebula, like magrathea mcp.",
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
    "NixOS VM tests in CI: kill nodes, partition the cluster, kill -9 the agent, laptop offline > L, clock error."],
    size=14, color=GREY, bullets=False)

# 11 Security (1/2)
s = new_slide("Security (1/2): infrastructure", "always on the agenda")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Threat", "Countermeasure", "State"], [
    ["Attacker gets access to a node / CA key", "One CA for each node. Remove it from the bundle. Later: TPM/HSM.", "proposed"],
    ["Unauthorized node joins the cluster", "Mandatory offline root key signs the membership.", "proposed"],
    ["False API caller", "Nebula certificate + request signature with the identity key.", "proposed"],
    ["Admin error or stolen admin account", "Change review, risk classes, step-up, four-eyes, revisions, audit log.", "accepted"],
    ["Change of the audit history", "Hash chain of the revisions.", "accepted"],
    ["Supply chain", "Reproducible Nix builds, cosign, SLSA, SBOM. No unsigned self-update.", "planned"],
    ["Attack on the public endpoint", "Only enrollment + fallback renewal. Rate limits. Security review.", "planned"],
    ["Isolated node issues to revoked devices", "max_replica_staleness = B (secure default).", "proposed"],
    ["Telemetry leaks data", "Only through Nebula + token; no secrets; no names in labels by default.", "accepted"],
], [3.6, 6.8, 1.4], size=13, row_h=0.47)

# 11b Security (2/2)
s = new_slide("Security (2/2): clients, users and AI", "always on the agenda")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Threat", "Countermeasure", "State"], [
    ["Stolen device", "Short lifetime, suspend, blocklist. Later: key in TPM / Keystore.", "proposed"],
    ["Leaked join token", "Token in the URL fragment, hash only, expiry, single use, rate limits, audit.", "proposed"],
    ["Join link from an attacker", "Confirmation screen: organization, network, effects. Never automatic.", "proposed"],
    ["Malicious client or user override", "No control on the client: certificates, gateways, other hosts (ADR-0014).", "accepted"],
    ["False DNS answers in the overlay", "Answers only from Nebula IPs of known DNS hosts.", "proposed"],
    ["Prompt injection through MCP", "MCP only proposes. A human approves the diff from Magrathea in a Magrathea UI.", "accepted"],
    ["Secrets go to the LLM provider", "Keys and tokens never go through MCP. Admin can hide fields.", "accepted"],
    ["Abuse of the debug mode", "Opt-in by the user, time limit, read-only, visible queries, audit log.", "accepted"],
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
    "flake-parts, numtide/devshell, treefmt-nix, git-hooks.nix",
    "Static Go binary (no cgo). The same binary in all formats.",
    "nix flake check: tests, lint, NixOS VM tests.",
    "!Not used",
    "AppImage, Flatpak, Snap: no system service, no TUN.",
    "DMG: only for a later macOS .app.",
], size=15)
order = [("1", "Linux"), ("2", "Android"), ("3", "others (order open)")]
for i, (n, name) in enumerate(order):
    box(s, Inches(5.5) + i * Inches(2.45), BODY_TOP, Inches(2.3), Inches(0.75), [f"Platform stage {n}", name],
        fill=CORAL_LIGHT if n == "1" else TEAL_LIGHT, line=CORAL if n == "1" else TEAL, size=14)
table(s, Inches(5.5), BODY_TOP + Inches(1.0), Inches(7.23), ["Channel stage", "Channels"], [
    ["!start", "GitHub Releases, flake + cache, OCI (ghcr.io), Homebrew tap, Scoop, F-Droid (own + main), APK"],
    ["!later", "hosted deb/rpm/apk repositories (service), AUR, nixpkgs, homebrew-core, FreeBSD ports"],
    ["!delayed: purchase", "notarized macOS .pkg, signed MSI + winget, Google Play, iOS"],
], [1.6, 5.6], size=14, row_h=0.85,
      highlight={0: TEAL_LIGHT, 2: SAND_LIGHT})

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

# 15 Roadmap
s = new_slide("Roadmap", "plans/05")
phases = [
    ("0", "Spikes", "verify Nebula assumptions"),
    ("1", "One node", "Linux, CLI; replaces nebula-cert"),
    ("2", "Daily admin", "TUI, users, review, DNS, MCP stdio"),
    ("3", "More nodes", "Raft cluster, CA per node, chaos tests"),
    ("4", "Routing", "gateways, exit nodes, settings"),
    ("5", "Android", "platform 2: client, F-Droid"),
    ("6", "Frontends", "web GUI, passkeys, approver app, debug"),
    ("7", "Public + OIDC", "join link, .well-known, MCP HTTP"),
    ("8", "Other platforms", "macOS, Windows, BSD … (order open)"),
    ("9", "Hardening", "TPM/HSM, backup, review"),
]
cols = 5
bw, bh = Inches(2.3), Inches(1.75)
gx = (W - 2 * MARGIN - cols * bw) / (cols - 1)
for i, (n, name, desc) in enumerate(phases):
    r, c = divmod(i, cols)
    x = MARGIN + c * (bw + gx)
    yy = BODY_TOP + Inches(0.1) + r * (bh + Inches(0.4))
    fill, line = (CORAL_LIGHT, CORAL) if n == "0" else (TEAL_LIGHT, TEAL)
    box(s, x, yy, bw, bh, [f"Phase {n}", name, desc], fill=fill, line=line, size=15)
add_text(s, MARGIN, BODY_TOP + Inches(4.45), W - 2 * MARGIN, Inches(0.6), [
    "Later: MDM investigation (ADR-0018). Delayed until purchase: notarized macOS .pkg, signed MSI + winget, Google Play, iOS (ADR-0011)."],
    size=14, color=GREY, bullets=False)

# 16 Decisions
s = new_slide("Decisions (ADRs)", "adr/")
rows = [
    ["0001", "Record architecture decisions", "Accepted"],
    ["0002", "Design priorities", "Accepted"],
    ["0003", "ASD-STE100 for documentation", "Accepted"],
    ["0004", "Go as the implementation language", "Accepted"],
    ["0005", "Nix flakes as the build tool", "Accepted"],
    ["0006", "One Nebula CA for each node", "Proposed"],
    ["0007", "Bootstrap + operational certificates, outage budget", "Proposed"],
    ["0008", "Storage: hashicorp/raft + SQLite", "Proposed"],
    ["0009", "Two processes: control plane and Nebula", "Proposed"],
    ["0010", "Package formats", "Proposed"],
    ["0011", "Delay platforms that need a purchase", "Accepted"],
    ["0012", "Hosted service for package repositories", "Accepted"],
    ["0013", "Order of platform support", "Accepted"],
    ["0014", "Security does not depend on the client", "Accepted"],
    ["0015", "DNS service in the Nebula network", "Proposed"],
    ["0016", "Routing: subnet gateways and exit nodes", "Proposed"],
    ["0017", "Client settings with user overrides", "Accepted"],
    ["0018", "MDM support at a later time", "Accepted"],
    ["0019", "One join URL for installation and onboarding", "Proposed"],
    ["0020", "Embedded MCP server", "Accepted"],
    ["0021", "Change proposals, versioned audited config", "Accepted"],
    ["0022", "Opt-in debug mode for clients", "Accepted"],
    ["0023", "Monitoring: Prometheus, logs, OpenTelemetry", "Accepted"],
]
half = (len(rows) + 1) // 2
col_w = (W - 2 * MARGIN - Inches(0.3)) / 2
for i, part in enumerate((rows[:half], rows[half:])):
    table(s, MARGIN + i * (col_w + Inches(0.3)), BODY_TOP, col_w, ["ADR", "Title", "Status"], part,
          [0.8, 4.6, 1.3], size=12, row_h=0.4,
          highlight={j: (TEAL_LIGHT if r[2] == "Accepted" else SAND_LIGHT) for j, r in enumerate(part)})

# 17 Open questions
s = new_slide("Open questions", "plans/06")
add_text(s, MARGIN, BODY_TOP, Inches(5.9), Inches(5.3), [
    "Default outage budget: 3 days / 7 days?",
    "Bootstrap path: public HTTPS as last fallback?",
    "Must each lighthouse run Magrathea?",
    "Offline root key: mandatory (recommended)?",
    "More than one network for each cluster in v1?",
    "Strict outbound firewall rules?",
    "Local users or OIDC only?",
    "Default overlay DNS zone?",
    "Kill switch default for exit nodes?",
    "Desktop URL handler for join links?",
    "Risk classes and approval rules correct?",
    "MCP also on the public endpoint?",
], size=14)
add_text(s, Inches(6.9), BODY_TOP, Inches(5.9), Inches(5.3), [
    "Android scope at the start?",
    "Web frontend: SvelteKit, React or htmx?",
    "License: MIT/Apache-2.0 or AGPL?",
    "Names in certificates?",
    "max_replica_staleness = B (recommended)?",
    "Enrollment without quorum with IP pool leases?",
    "Which package hosting service? Self-update?",
    "Order of the other platforms after Android?",
    "Default override rules correct?",
    "MDM: which platform first?",
    "Public join page, or only own join hosts?",
    "Which fields does MCP hide by default?",
    "Debug mode for service devices without a human?",
    "Metrics for each device: default off?",
], size=14)

# 18 Current state
s = new_slide("Current state", DATE)
box(s, MARGIN, BODY_TOP, Inches(3.7), Inches(1.0), ["Phase", "Concept – no code"],
    fill=CORAL_LIGHT, line=CORAL, size=18)
add_text(s, MARGIN, BODY_TOP + Inches(1.2), Inches(5.9), Inches(4.3), [
    "!Done",
    "Plans 01–12 in plans/",
    "ADR-0001 to ADR-0023 in adr/",
    "This presentation in docs/",
    "Git repository",
    "!Accepted",
    "Go, Nix, design priorities, STE, platform order (Linux → Android → others), delayed platforms, hosted repositories later",
    "Security not on the client, user overrides in advanced mode, MDM later",
    "MCP server, change review with revisions, opt-in debug mode, monitoring",
], size=14)
add_text(s, Inches(6.9), BODY_TOP, Inches(5.9), Inches(5.4), [
    "!Next steps",
    "Review the proposed ADRs 0006–0010, 0015, 0016, 0019.",
    "Answer the open questions.",
    "Make the Nix flake skeleton.",
    "Start the Phase 0 spikes.",
    "!Risks to verify in Phase 0",
    "Multi-CA bundle and CA removal",
    "Certificate change with the same IP and key",
    "Hot reload without loss of tunnels",
    "Re-adoption of the Nebula child process",
    "Static builds without cgo for all targets",
    "Exit nodes without routing loops; more than one gateway",
], size=14)

out = sys.argv[1] if len(sys.argv) > 1 else "magrathea.pptx"
prs.save(out)
print(f"wrote {out} ({_slide_no} slides)")
