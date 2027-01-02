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

DATE = "2027-01-02"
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


# ---------------------------------------------------------------- helpers of the story slides (from the presentation of Wonko)
#
# These helpers use inches (float). Each color has one meaning on all slides:
#   USER (navy)      the user and the devices of the user
#   ORG (sand)       the admins and the organization
#   SERVER (grey)    the server nodes
#   DEVICE (teal)    the agent and Nebula on a device
#   LIMIT (coral)    a limit, a danger, a refusal
#   SURE (green)     a guarantee, a valid state
#   OPEN (violet)    a part without a decision (an open question of plans/06)
#   PLAIN (white)    all other content

GREEN = RGBColor(0x5B, 0x9A, 0x4A)
GREEN_LIGHT = RGBColor(0xE1, 0xF0, 0xDA)
VIOLET = RGBColor(0x6B, 0x5C, 0xA5)
VIOLET_LIGHT = RGBColor(0xE8, 0xE3, 0xF4)
DARK = RGBColor(0x3A, 0x44, 0x52)

USER = (NAVY, NAVY, WHITE)
ORG = (SAND_LIGHT, SAND, INK)
SERVER = (GREY_LIGHT, GREY, INK)
DEVICE = (TEAL_LIGHT, TEAL, INK)
LIMIT = (CORAL_LIGHT, CORAL, INK)
SURE = (GREEN_LIGHT, GREEN, INK)
OPEN = (VIOLET_LIGHT, VIOLET, INK)
PLAIN = (WHITE, GREY, INK)

LEFT = 0.6
FULL = 12.13
BOTTOM = 6.88


def I(x):
    return Inches(x)


def _char_w(ch):
    if ch in "il.,:;'|!jI ":
        return 0.26
    if ch in "tfr-()\"/[]":
        return 0.34
    if ch in "mwMW":
        return 0.85
    if ch.isupper() or ch in "+=<>":
        return 0.68
    return 0.56


def text_w(text, size, bold=False):
    """The estimated width of a text in inches (Liberation Sans)."""
    return sum(_char_w(c) for c in text) * size / 72 * (1.05 if bold else 0.98)


def n_lines(text, width, size, bold=False):
    """The estimated number of lines of a paragraph in a box of this width (inches)."""
    lines, cur = 1, 0.0
    space = text_w(" ", size, bold)
    for word in text.split(" "):
        w = text_w(word, size, bold)
        if cur and cur + space + w > width:
            lines += 1
            cur = w
        else:
            cur = cur + space + w if cur else w
    return lines


def est_h(width, title, lines, size=14, bullets=False):
    """The estimated height of a card with this text (inches)."""
    usable = (width - 0.24) * 0.96
    lh = size * 1.17 / 72
    h = 0.16
    if title:
        h += n_lines(title, usable, size, bold=True) * lh + 3 / 72
    for t in lines:
        h += n_lines(t, usable - (0.3 if bullets else 0), size) * lh + 3 / 72
    return h + 0.03


def _shape(slide, kind, x, y, w, h, style, dash=False, width=1.25):
    shp = slide.shapes.add_shape(kind, I(x), I(y), I(w), I(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = style[0]
    shp.line.color.rgb = style[1]
    shp.line.width = Pt(width)
    if dash:
        ln = shp.line._get_or_add_ln()
        ln.append(ln.makeelement(qn("a:prstDash"), {"val": "dash"}))
    return shp


def card(slide, x, y, w, h, title, lines, style=PLAIN, size=14, bullets=False, anchor=MSO_ANCHOR.TOP,
         dash=False, center=False):
    """A box with a bold title and body text. h=None: the height comes from the text. Returns the bottom y."""
    need = est_h(w, title, lines, size, bullets)
    if h is None:
        h = need
    elif h < need - 0.06:
        print(f"warning: slide {_slide_no}: card '{title or lines[0][:30]}' needs {need:.2f}, has {h:.2f}",
              file=sys.stderr)
    shp = _shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, style, dash=dash)
    shp.adjustments[0] = min(0.08, 0.07 / max(min(w, h), 0.1))
    tf = shp.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.12)
    tf.margin_top = tf.margin_bottom = Inches(0.07)
    first = True
    if title:
        p = tf.paragraphs[0]
        first = False
        p.space_after = Pt(3)
        p.alignment = PP_ALIGN.CENTER if center else PP_ALIGN.LEFT
        run = p.add_run()
        run.text = title
        style_run(run, size, SAND if style is USER else style[2], bold=True)
    for text in lines:
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.space_after = Pt(3)
        p.alignment = PP_ALIGN.CENTER if center else PP_ALIGN.LEFT
        if bullets:
            set_bullet(p, 0, "•")
        run = p.add_run()
        run.text = text
        style_run(run, size, style[2])
    return y + h


def row(slide, y, items, x=LEFT, width=FULL, gap=0.15, size=14, h=None, bullets=False):
    """Cards of the same width and height in one row. items: (title, lines, style). Returns the bottom y."""
    n = len(items)
    w = (width - gap * (n - 1)) / n
    if h is None:
        h = max(est_h(w, t, ls, size, bullets) for t, ls, _ in items)
    for i, (t, ls, st) in enumerate(items):
        card(slide, x + i * (w + gap), y, w, h, t, ls, style=st, size=size, bullets=bullets)
    return y + h


def node(slide, x, y, w, h, lines, style=PLAIN, size=14, dash=False):
    """A small box of a diagram: text in the center, the first line bold."""
    shp = _shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, style, dash=dash)
    shp.adjustments[0] = min(0.08, 0.07 / max(min(w, h), 0.1))
    tf = shp.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.06)
    tf.margin_top = tf.margin_bottom = Inches(0.03)
    for i, text in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = PP_ALIGN.CENTER
        run = p.add_run()
        run.text = text
        style_run(run, size, style[2], bold=(i == 0))
    return shp


def open_tag(slide, x, y, w, text):
    """A part without a decision. One look on all slides. Returns the bottom y."""
    return card(slide, x, y, w, None, None, [text], style=OPEN, size=14)


def note(slide, x, y, w, text, size=14, color=INK, bold=False, align=PP_ALIGN.LEFT):
    """Plain text without a box. Returns the bottom y."""
    h = n_lines(text, w - 0.1, size, bold) * size * 1.17 / 72 + 0.12
    add_text(slide, I(x), I(y), I(w), I(h), [("!" if bold else "") + text], size=size, color=color, bullets=False,
             align=align)
    return y + h


def arr(slide, x1, y1, x2, y2, color=DARK, dash=False, both=False, width=2.0, head=True):
    fb = slide.shapes.build_freeform(int(I(x1)), int(I(y1)), scale=1.0)
    fb.add_line_segments([(int(I(x2)), int(I(y2)))], close=False)
    c = fb.convert_to_shape()
    c.fill.background()
    c.line.color.rgb = color
    c.line.width = Pt(width)
    ln = c.line._get_or_add_ln()
    if dash:
        ln.append(ln.makeelement(qn("a:prstDash"), {"val": "dash"}))
    if both:
        ln.append(ln.makeelement(qn("a:headEnd"), {"type": "triangle"}))
    if head:
        ln.append(ln.makeelement(qn("a:tailEnd"), {"type": "triangle"}))
    return c


def polyarrow(slide, points, color=DARK, width=2.0):
    """An arrow with corners. points: list of (x, y) in inches; the head is at the last point."""
    fb = slide.shapes.build_freeform(int(I(points[0][0])), int(I(points[0][1])), scale=1.0)
    fb.add_line_segments([(int(I(x)), int(I(y))) for x, y in points[1:]], close=False)
    c = fb.convert_to_shape()
    c.fill.background()
    c.line.color.rgb = color
    c.line.width = Pt(width)
    ln = c.line._get_or_add_ln()
    ln.append(ln.makeelement(qn("a:tailEnd"), {"type": "triangle"}))
    return c


def lab(slide, x, y, w, text, color=DARK, align=PP_ALIGN.CENTER, size=14):
    return add_text(slide, I(x), I(y), I(w), I(0.3), [text], size=size, color=color, bullets=False, align=align)


def band(slide, text):
    """The person and the situation of a story, below the header."""
    add_text(slide, I(LEFT), I(1.36), I(FULL), I(0.5), ["!" + text], size=16, color=NAVY, bullets=False,
             anchor=MSO_ANCHOR.MIDDLE)
    arr(slide, LEFT, 1.9, LEFT + FULL, 1.9, color=GREY, width=0.75, head=False)


STEP_TOP = 2.05
RIGHT_X = 8.2
RIGHT_W = 4.53


def numbered(slide, x, y, w, items, row_h=None, size=15, bottom=BOTTOM):
    """A sequence of numbered steps, one below the other. Returns the bottom y."""
    if row_h is None:
        row_h = (bottom - y) / len(items)
    for i, text in enumerate(items):
        need = n_lines(text, (w - 0.68) * 0.96, size) * size * 1.17 / 72 + 0.1
        if need > row_h + 0.03:
            print(f"warning: slide {_slide_no}: step {i + 1} needs {need:.2f}, has {row_h:.2f}", file=sys.stderr)
        top = y + i * row_h
        mid = top + (row_h - 0.08) / 2
        d = 0.42
        c = slide.shapes.add_shape(MSO_SHAPE.OVAL, I(x), I(mid - d / 2), I(d), I(d))
        c.fill.solid()
        c.fill.fore_color.rgb = DARK
        c.line.fill.background()
        tf = c.text_frame
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        run = p.add_run()
        run.text = str(i + 1)
        style_run(run, 14, WHITE, bold=True)
        if i < len(items) - 1:
            arr(slide, x + d / 2, mid + d / 2, x + d / 2, mid + row_h - d / 2, color=DARK, width=1.0, head=False)
        add_text(slide, I(x + 0.58), I(top), I(w - 0.58), I(row_h - 0.08), [text], size=size, bullets=False,
                 anchor=MSO_ANCHOR.MIDDLE)
    return y + len(items) * row_h


def screen(slide, x, y, w, title, lines, size=12):
    """A view or an output of Magrathea, with its title in a bar. Returns the bottom y."""
    bar_h = 0.4
    bar = _shape(slide, MSO_SHAPE.RECTANGLE, x, y, w, bar_h, (WHITE, GREY, GREY), width=1.0)
    tf = bar.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = Inches(0.12)
    tf.margin_top = tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.LEFT
    run = p.add_run()
    run.text = title
    style_run(run, 14, GREY, bold=True)
    h = 0.2 * len(lines) + 0.22
    code(slide, I(x), I(y + bar_h), I(w), I(h), lines, size=size)
    return y + bar_h + h


def story(title, kicker, person, steps, bottom=BOTTOM):
    """A story slide: the person, numbered steps on the left. The caller fills the right column."""
    s = new_slide(title, kicker)
    band(s, person)
    numbered(s, LEFT, STEP_TOP, 7.3, steps, bottom=bottom)
    return s


def flow(slide, y, items, x=LEFT, width=FULL, gap=0.36, size=14):
    """Cards in one row with arrows between them. items: (title, lines, style). Returns the bottom y."""
    n = len(items)
    w = (width - gap * (n - 1)) / n
    h = max(est_h(w, t, ls, size) for t, ls, _ in items)
    for i, (t, ls, st) in enumerate(items):
        cx = x + i * (w + gap)
        card(slide, cx, y, w, h, t, ls, style=st, size=size)
        if i < n - 1:
            arr(slide, cx + w + 0.04, y + h / 2, cx + w + gap - 0.04, y + h / 2)
    return y + h


def color_cells(tbl, col, styles):
    """Give the cells of one column the color of their part. styles: one style for each body row."""
    for r, st in enumerate(styles):
        cell = tbl.cell(r + 1, col)
        cell.fill.solid()
        cell.fill.fore_color.rgb = st[0]
        for p in cell.text_frame.paragraphs:
            for run in p.runs:
                run.font.color.rgb = st[2]

STYLES = {"USER": USER, "ORG": ORG, "SERVER": SERVER, "DEVICE": DEVICE, "LIMIT": LIMIT, "SURE": SURE,
          "OPEN": OPEN, "PLAIN": PLAIN}


def story_slide(d):
    """A story from its data: the person, the steps, a view on the right, and cards below it."""
    s = story(d["title"], d["kicker"], d["person"], d["steps"])
    y = screen(s, RIGHT_X, STEP_TOP, RIGHT_W, d["screen_title"], d["screen"], size=d.get("screen_size", 12))
    for c in d["cards"]:
        y = card(s, RIGHT_X, y + 0.1, RIGHT_W, None, c.get("title"), [c["text"]], style=STYLES[c["style"]],
                 size=c.get("size", 13))
    if y > BOTTOM + 0.05:
        print(f"warning: slide {_slide_no}: the right column ends at {y:.2f}", file=sys.stderr)
    return s


# ---------------------------------------------------------------- slides

# 1 Title
s = prs.slides.add_slide(BLANK)
bg = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, W, H)
bg.fill.solid()
bg.fill.fore_color.rgb = NAVY
bg.line.fill.background()
bnd = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(4.55), W, Inches(0.08))
bnd.fill.solid()
bnd.fill.fore_color.rgb = TEAL
bnd.line.fill.background()
add_text(s, MARGIN, Inches(2.0), W - 2 * MARGIN, Inches(1.4), ["Magrathea"], size=60,
         color=WHITE, bullets=False)
add_text(s, MARGIN, Inches(3.3), W - 2 * MARGIN, Inches(1.0),
         ["A distributed management system for Nebula networks"], size=26, color=SAND, bullets=False)
add_text(s, MARGIN, Inches(4.9), W - 2 * MARGIN, Inches(1.2),
         ["The design: stories of users and admins, and how it operates",
          f"Status: Phases 1 to 8 (releases 0.2 to 0.60) – {DATE}"], size=18, color=WHITE, bullets=False)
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
clients = [("magrathea agent", "+ magrathea nebula (2 units)"), ("CLI of the users", "login, admin, change"),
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
s = new_slide("What do server, agent and nebula mean?", "ADR-0009")
roles = [
    ("magrathea server", "the server node", TEAL_LIGHT, TEAL, [
        "CA of the node: issues and renews all certificates",
        "API: TCP 4242 (TLS with pins, signed requests)",
        "State: Raft (3 or 5 voters) + SQLite",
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
        "DNS stub resolver, port 53",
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

# 5a3 Frontends
s = new_slide("The frontends", "doc/frontends.md, ADR-0014")
y = row(s, 1.45, [
    ("CLI", ["magrathea login, admin, change. -json for scripts."], ORG),
    ("TUI", ["magrathea tui. Runs each CLI command through the command palette."], ORG),
    ("Web GUI", ["magrathea gui. A local web server on localhost. Also in the Android app."], ORG),
    ("Tray", ["magrathea tray on the Linux desktop and in the macOS menu bar. Shows the web GUI."], ORG),
    ("MCP", ["magrathea mcp for an AI tool on this device. Reads, analyzes and proposes."], ORG),
], size=14, gap=0.15)
y = card(s, LEFT, y + 0.2, FULL, None, "One session, one review, the same functions", [
    "All frontends use the agent socket of the device and the same session: a login in one frontend is a login in "
    "all of them. Each change shows the same review in the CLI, the TUI and the web GUI. The commands of the host and "
    "the offline root key are only in the CLI."], style=PLAIN, size=15)
y = row(s, y + 0.2, [
    ("The server nodes check each change", ["The frontends only show and ask. The server nodes check the session, the "
                                            "role, the step-up and the approvals of each change again (ADR-0014)."],
     SURE),
    ("MCP only proposes", ["Data from the network can try to control the AI. Thus a person approves each change of MCP "
                           "in another frontend. MCP gets no keys and no token values."], LIMIT),
], size=15)

# 5b Persons of the stories
s = new_slide("The persons of the stories", "plans/01")
note(s, LEFT, 1.45, FULL, "The stories that follow show Magrathea from the view of four persons. Each story is "
     "the real behavior of the code: the commands and the outputs come from the documentation and the tests.", size=17)
row(s, 2.5, [
    ("Ada", ["The owner of the network and an admin. Ada starts the network and decides the policy."], ORG),
    ("Ben", ["A second admin. Ben and Ada review the changes of each other."], ORG),
    ("Chris", ["A user with a Linux laptop and an Android phone. Chris uses the network every day."], USER),
    ("Dana", ["A developer. Dana runs a service, and its backend must know who calls it."], USER),
], size=16, gap=0.2)
row(s, 4.6, [
    ("User stories 1 to 5", ["Chris joins, uses the phone, reaches a host by name, loses a device, and has a "
                             "problem that nobody can explain."], PLAIN),
    ("Admin stories 1 to 8", ["Ada starts the network, changes the policy with Ben, loses a server node and all "
                              "server nodes, and connects the identity provider. Dana publishes a service. The network "
                              "goes into git. A device management system restricts a laptop."],
     PLAIN),
], size=16, gap=0.2)

# The stories (the persons: slide "The persons of the stories"). Each command and each output line comes from the
# documentation and the code of the same commit; long outputs are shortened ("…").
STORIES = [
    {
        "title": "User story 1: Chris joins with the laptop",
        "kicker": "doc/user/join.md",
        "person": "Chris is a new user with a Linux laptop. Ada, the owner of the network, invites Chris.",
        "steps": [
            "Ada makes an invitation: magrathea admin token create -user chris. It is valid for 24 hours and for one "
            "device. Ada tells Chris the network fingerprint by phone.",
            "Chris starts sudo magrathea-join and gives the MGJ1 text or the join link. The web GUI and the tray "
            "(\"Join a network…\") ask the same questions.",
            "The command asks for the name of the device. The default is the host name.",
            "The command shows the network and its fingerprint. Chris compares the fingerprint with the fingerprint "
            "from Ada and types y.",
            "The laptop makes its keys and joins. The token has the mode auto: the laptop is active at once. Then "
            "Chris sets a password and TOTP (magrathea credential setup).",
            "magrathea status shows the state of the laptop. Its name in the overlay is laptop.chris.home.internal.",
        ],
        "screen_title": "The confirmation that Chris sees",
        "screen": [
            "Join a network (Ctrl-C cancels).",
            "Network:      home",
            "Fingerprint:  3f2a 91c0 5be7 … 0d4e",
            "Verified:     from your invitation",
            "Join this network? [y/N] y",
            "The device laptop joined the network.",
        ],
        "cards": [
            {"text": "The laptop makes its keys at the join. The keys never leave the laptop.", "style": "SURE"},
            {"title": "A public invitation", "text": "A link or a QR code without a token is \"not verified\": anybody "
             "can make one. Compare the fingerprint with the admin.", "style": "LIMIT"},
        ],
    },
    {
        "title": "User story 2: Chris uses the phone in a café",
        "kicker": "doc/user/android.md",
        "person": "Chris adds an Android phone and works in a café with a public Wi-Fi. Ada offers the exit node eu-1.",
        "steps": [
            "On the laptop, Chris selects \"Add a device\" in the web GUI. Chris has no role: an admin must approve "
            "the new phone.",
            "In the app, Chris selects \"Scan QR code\". The app asks for the name of the phone and shows the network "
            "fingerprint. Chris compares it and joins.",
            "The phone shows a verification code. Ada compares the code with Chris and approves the phone. Chris "
            "selects \"Connect\". Android asks for the VPN permission one time.",
            "In the café, Chris selects the exit node eu-1 on the tab \"Home\". The internet traffic goes through the "
            "tunnel to eu-1. The local network stays local, unless the admin blocks it.",
            "Chris turns on \"Always-on VPN\" and \"Block connections without VPN\" in Android. The app can not turn "
            "them on itself. The tab \"Home\" shows both switches.",
            "When eu-1 is not reachable for 30 seconds, the traffic goes directly, and \"Home\" says it. With the "
            "kill switch, nothing goes directly.",
        ],
        "screen_title": "The tab \"Home\" of the app",
        "screen": [
            "home",
            "Connected",
            "3 direct   via n1: 1",
            "Exit node: eu-1",
            "Android: Always-on VPN on,",
            "  block connections without VPN on",
            "Exit node",
            "Mode: on by default. In use: eu-1",
            "(•) eu-1",
            "( ) No exit node (only the overlay)",
        ],
        "cards": [
            {"text": "The exit node gives only the public address ranges. It blocks its own local networks and the "
             "metadata service of a cloud.", "style": "SURE"},
            {"title": "Information, not a control", "text": "The phone reports its two switches to the admins. A "
             "changed app can report other values.", "style": "LIMIT"},
        ],
    },
    {
        "title": "User story 3: the NAS by its name",
        "kicker": "doc/admin/dns.md, policy.md",
        "person": "Chris needs the file share of the NAS. The policy denies all traffic that it does not allow.",
        "steps": [
            "Ada adds one line to the policy: allow from user:chris to device:nas tcp/445. magrathea admin policy set "
            "shows the review first. Ada confirms it.",
            "The server nodes compile the Nebula firewall of each host from the policy. The agents apply it in some "
            "seconds.",
            "On the laptop, Chris opens smb://nas.home.internal. The agent of the laptop answers the name, also when "
            "no server node is reachable.",
            "Chris tries ssh nas.home.internal. The policy has no rule for tcp/22. Nebula on the NAS drops the "
            "packets: Chris sees a timeout.",
            "Chris asks Ada. Ada runs magrathea admin path laptop nas tcp/22. The output says why the policy does not "
            "permit the packet. For a permitted packet, it shows the policy lines.",
            "The laptop knows only the names of the hosts that it can reach, of the server nodes and of the admin "
            "records.",
        ],
        "screen_title": "Why the policy refuses ssh",
        "screen": [
            "$ magrathea admin path laptop nas tcp/22",
            "laptop nas tcp/22: not permitted (no",
            " inbound rule of the target admits the",
            " source: the policy denies it (default",
            " deny); policy revision 7)",
            "$ magrathea admin path … tcp/445",
            "laptop nas tcp/445: permitted (allowed;",
            " policy revision 7)",
            "  policy line 3: allow from user:chris",
            "   to device:nas tcp/445",
        ],
        "screen_size": 11,
        "cards": [
            {"text": "The NAS checks each packet itself. Its Nebula firewall admits only the certificates that the "
             "policy names. A changed laptop can not get more access.", "style": "SURE"},
            {"text": "admin path says if the policy permits a packet, not how it travels. Only the roles owner, admin, "
             "approver and viewer can use it.", "style": "LIMIT"},
        ],
    },
    {
        "title": "User story 4: Chris loses the phone",
        "kicker": "doc/admin/devices.md",
        "person": "Chris loses the phone pixel on a train. The phone is still in the network.",
        "steps": [
            "On the laptop, Chris runs magrathea admin device list. A user without a role sees the own devices, and "
            "when a server node saw each one last.",
            "Chris tells Ada. Only an owner or an admin can revoke a device.",
            "Ada runs magrathea admin device revoke pixel. The review shows the risk class medium: Ada needs a "
            "step-up, a login in the last 10 minutes.",
            "The certificates of the phone go on the blocklist. Each online host gets it in some seconds. A "
            "revocation is final: the phone must join again.",
            "If nobody revokes a lost device, two limits stop it: the idle limit (30 days without a renewal) and the "
            "confirmation limit (180 days without a login of Chris on it).",
            "Before Chris gives an old phone to another person, Chris uses \"Forget network\". The phone revokes "
            "itself and deletes its keys and its state.",
        ],
        "screen_title": "Chris looks, Ada revokes",
        "screen": [
            "$ magrathea admin device list",
            "NAME    STATE   ADDRESS     OWNER",
            "laptop  active  10.87.0.21  chris",
            "pixel   active  10.87.0.22  chris",
            "  (seen 2d ago)",
            "$ magrathea admin device revoke pixel",
            "Review: risk medium",
            "Apply this change? [y/N] y",
            "Applied: revision 215",
        ],
        "cards": [
            {"title": "An offline host", "text": "A host that is offline gets the blocklist when it is online "
             "again. Until then, it still accepts the revoked device.", "style": "LIMIT"},
            {"text": "The admins can set shorter limits for a group, a user or a device, for example -confirm 8h.",
             "style": "ORG"},
        ],
    },
    {
        "title": "User story 5: a strange problem",
        "kicker": "doc/admin/debug.md, ADR-0103",
        "person": "Some times the name of the NAS does not resolve on the laptop of Chris. The logs do not explain it.",
        "steps": [
            "Chris starts a local diagnostic capture: sudo magrathea debug capture start -for 2h. It needs the right "
            "of the settings.",
            "The agent writes much data into one file on the laptop: the log at the level debug, the network events, "
            "the DNS queries, the new tunnels and a snapshot each minute.",
            "The problem comes again. Chris stops the capture and exports it. Chris gives the file only to a person "
            "that Chris trusts.",
            "For live data, Chris accepted the debug grant of the network: magrathea debug grant accept. The grant "
            "permits sessions of at most 2 hours with some scopes.",
            "Ada starts a session in these limits: magrathea admin debug session -for 1h -scope state laptop on. "
            "Ben, a debugger, reads the state of the laptop.",
            "The laptop shows the session in magrathea status. Chris can end it at once: magrathea debug off.",
        ],
        "screen_title": "The capture on the laptop",
        "screen": [
            "$ sudo magrathea debug capture start \\",
            "    -for 2h",
            "Capture: runs until 2026-12-30 16:40",
            "  (started 2026-12-30 14:40), 2.1 KiB.",
            "$ magrathea debug capture stop",
            "Capture: ended at 2026-12-30 15:10",
            "  (stopped by the user), 3.4 MiB.",
            "$ sudo magrathea debug capture export \\",
            "    capture.gz",
            "Wrote capture.gz (3.4 MiB).",
        ],
        "cards": [
            {"text": "The capture file never goes to the server nodes. An admin can not start a capture, also not "
             "with the debug grant.", "style": "SURE"},
            {"text": "The agent checks each query against its own copy of the grant. A server node can not make the "
             "grant larger.", "style": "SURE"},
        ],
    },
    {
        "title": "Admin story 1: Ada starts a network",
        "kicker": "doc/getting-started.md",
        "person": "Ada starts the network home: one server host with a public name, the laptop of Ada and a NAS.",
        "steps": [
            "On the laptop, Ada makes the offline root key (magrathea root init). The key never goes to a server node.",
            "On the server host, magrathea install -server and magrathea-server-init make the network home. The root "
            "signs the first manifest. The command shows the network fingerprint.",
            "Ada joins the laptop with the invitation owner.mgjoin, compares the fingerprint and types y. The laptop "
            "makes its keys: they never leave it.",
            "Ada sets a password and TOTP (magrathea credential setup), and keeps the 10 recovery codes offline. Then "
            "Ada logs in.",
            "Ada invites the NAS with a token in the mode holding. The NAS stays in quarantine. Ada compares its "
            "verification code and approves it.",
            "The empty policy denies all traffic. Ada writes one allow rule and sets it. The review shows the risk "
            "and the effect. The agents apply the new firewall in some seconds.",
        ],
        "screen_title": "What Ada types",
        "screen": [
            "# laptop: the offline root key",
            "magrathea root init -out root.key",
            "# server host",
            "sudo magrathea-server-init \\",
            "  -network home -owner ada \\",
            "  -endpoint vpn.example.com \\",
            "  -root-pub MGK1:…",
            "# laptop",
            "sudo magrathea-join -name laptop \\",
            "  owner.mgjoin",
        ],
        "cards": [
            {"title": "Default deny", "text": "allow from user:ada to device:nas tcp/22 opens one port in one "
             "direction. The NAS can not open connections to the laptop.", "style": "PLAIN"},
            {"text": "Without the root key, nobody can restore a backup. Keep the key and its passphrase in two "
             "places, offline.", "style": "LIMIT"},
        ],
    },
    {
        "title": "Admin story 2: Ben reviews a change",
        "kicker": "doc/admin/changes.md",
        "person": "Ada wants SSH for the group dev on all servers. Ben is the second admin.",
        "steps": [
            "Ada adds the rule to the policy. The review shows risk high: the group dev gets tcp/22 on 14 hosts. The "
            "review also shows what this class needs.",
            "Ada renews the step-up (magrathea login -step-up: the password and a TOTP code, or a passkey). The "
            "device of Ada signs the change set. It becomes a proposal.",
            "Ben sees the proposal in the CLI, the TUI or the web GUI. magrathea change show gives the operations, "
            "the effects and the hash.",
            "Ben approves with an own step-up. The change applies as a new revision in a hash chain. magrathea change "
            "rollback reverts it later.",
            "When Ben is not available, Ada can approve alone with the offline root key (break-glass). All admins see "
            "an alert.",
            "The owners can make each class stronger (magrathea admin approval set). A weaker table waits 72 hours. "
            "Each owner or admin can cancel it alone.",
        ],
        "screen_title": "What Ben sees",
        "screen": [
            "$ magrathea change list -proposed",
            "$ magrathea change show chg_4f2a…",
            "Change set chg_4f2a…, proposed, by ada",
            "Review: risk high",
            "Needs: step-up + a second owner or admin",
            "  group:dev gets tcp/22 on 14 hosts",
            "$ magrathea change approve chg_4f2a…",
            "Apply this change? [y/N] y",
            "Applied: revision 43",
        ],
        "cards": [
            {"text": "The approval of Ben signs only the change set that the review showed. When a node gives a "
             "different change set for the ID, the frontend refuses.", "style": "SURE"},
            {"text": "A proposal expires after 7 days. When another change comes first, Ada rebases it.",
             "style": "LIMIT"},
        ],
    },
    {
        "title": "Admin story 3: a server node fails",
        "kicker": "doc/admin/server-nodes.md",
        "person": "Ada has one server node. When it is down, new tunnels and renewals fail. Ada adds n2 and n3.",
        "steps": [
            "On n2, magrathea-server-join prepare makes the keys of the node. Ada adds it (magrathea admin node add): "
            "a critical change. The offline root signs the new manifest.",
            "Each node has its own CA, its own lighthouse and a copy of the state (Raft). n3 joins the same way: "
            "3 voters.",
            "n1 fails. n2 and n3 keep the quorum. Changes continue. The devices use the next node for renewals and "
            "tunnels.",
            "n2 fails too: no quorum. n3 renews from its copy of the state until the staleness limit. Admin changes "
            "wait.",
            "To block a device now, Ada revokes it on n3 (magrathea admin device revoke -local). n3 sends the "
            "revocation to the cluster when the quorum is back.",
            "When no node answers, the devices operate for the outage budget B (default 24 hours). The certificate "
            "lifetime is 4/3 × (B + 2 min): about 32 hours.",
        ],
        "screen_title": "Before the failure: admin node list",
        "screen": [
            "Network fingerprint 033bc0c0…",
            "Manifest version 3, offline root: true",
            "Voter management manual, target 3",
            "n1  voter  raft voter  10.87.0.1  leader",
            "n2  voter  raft voter  10.87.0.2",
            "n3  voter  raft voter  10.87.0.3",
        ],
        "cards": [
            {"text": "With two or more nodes, a device applies a new configuration only when a second node gives the "
             "same. One compromised node can not change the firewall of a device.", "style": "SURE"},
            {"text": "2 voters give no fault tolerance: the loss of one stops the changes. Use 3 or 5 voters.",
             "style": "LIMIT"},
        ],
    },
    {
        "title": "Admin story 4: all server nodes are gone",
        "kicker": "doc/admin/backups.md",
        "person": "A fire destroys the server room. Ada restores the network from the automatic backup.",
        "steps": [
            "Before the fire: Ada sets post-quantum age recipients (age-keygen -pq). The keys stay offline. The "
            "change is critical: Ben approves it too.",
            "Ada turns on the automatic backups and adds an S3 target with object lock. A new remote target waits "
            "72 hours. Each owner can cancel it alone.",
            "Each day, the leader uploads an encrypted backup. A different voter checks that the file is on the "
            "target. A missing file gives an alert.",
            "After the fire, Ada checks the newest file with magrathea backup verify and the network fingerprint. "
            "This check needs no age key.",
            "On a new host with the old endpoint, Ada runs magrathea server recover -from-backup. It asks for yes. "
            "The offline root signs the new manifest.",
            "The devices find the new node at the old endpoint. All users set their credentials again. Ada repeats "
            "the revocations after the backup.",
        ],
        "screen_title": "On the new host",
        "screen": [
            "$ sudo -u magrathea magrathea server \\",
            "    recover -from-backup b.mgbackup \\",
            "    -identity backup-key.txt -name n1 \\",
            "    -endpoint n1.example.org \\",
            "    -root-detached",
            "Restore of a lost network from …",
            "WARNING: the changes after the time",
            "of the backup are not in it. …",
            "Type yes to continue: yes",
            "Restored the state up to entry 90311. …",
        ],
        "cards": [
            {"text": "A backup has no node keys and no credential key. Only the holders of the recipient keys can "
             "read it.", "style": "SURE"},
            {"text": "The changes after the backup are lost, also revocations. The restore needs the offline root.",
             "style": "LIMIT"},
        ],
    },
    {
        "title": "Admin story 5: the identity provider",
        "kicker": "doc/admin/users.md, edge.md",
        "person": "Ada connects the IdP of the organization. Later, Chris leaves the organization.",
        "steps": [
            "Ada adds the IdP: magrathea admin idp put -name corp -issuer <URL>. The IdP identifies the persons. The "
            "roles come only from Magrathea, never from the IdP.",
            "Ada attaches the edge. It keeps the OIDC redirects and the SCIM requests until a server node gets them. "
            "The edge has no secret of the network and makes no decision.",
            "Ada writes the identity rules in CEL: deny, grant (the groups) and enroll (the mode of a new device). "
            "Ada tests them with the claims of a token, then sets them.",
            "Ada gives the join file of magrathea admin idp descriptor corp to all persons. Chris logs in at the IdP "
            "and enrolls a laptop. The first enrollment makes the user.",
            "Ada makes a SCIM token (magrathea admin idp scim-token corp). The IdP creates, changes and deactivates "
            "the users through the edge.",
            "Chris leaves. The IdP deactivates Chris through SCIM. The devices of Chris get the state lapsed, and the "
            "sessions end. Their certificates go on the blocklist.",
        ],
        "screen_title": "Ada tests the rules",
        "screen": [
            "$ magrathea admin idp rules test \\",
            "    -idp corp -claims chris.json \\",
            "    rules.txt",
            "groups: developers",
            "groups from the IdP: -",
            "enroll: mode approval, profile -",
        ],
        "cards": [
            {"text": "A missing claim never opens access: an error in a deny rule denies. Without a matching enroll "
             "rule, nobody enrolls.", "style": "SURE"},
            {"title": "The mass brake", "text": "SCIM deactivates in 1 hour at most 10 % of the users (at least 20). "
             "The node holds the rest, and an admin decides.", "style": "ORG"},
            {"text": "TLS ends at the edge. Its operator sees the SCIM requests and the OIDC codes in transit.",
             "style": "LIMIT"},
        ],
    },
    {
        "title": "Admin story 6: Dana publishes a service",
        "kicker": "doc/admin/service-identity.md",
        "person": "Dana runs a wiki on the server web2. The wiki must know who calls it, without its own login.",
        "steps": [
            "Ada turns on the services and makes an offer for the profile web with -identity. The review says: the "
            "host learns the logins of the callers.",
            "Dana is root on web2 and publishes the wiki: magrathea services publish -name wiki -port 443 -to "
            "share-web. The agent signs the request. Ada approves the service.",
            "Dana sets a backend on a unix socket: magrathea services backend wiki 443=unix:/run/wiki/magrathea.sock. "
            "Only the host sets this form.",
            "Ada adds a policy line: allow from group:staff to group:share-web tcp/443. A client reaches the service, "
            "not the server web2 or its other ports.",
            "Chris opens the wiki. The proxy takes the identity from the certificate of the tunnel. "
            "Then it sends a header with the identity before the data.",
            "The wiki reads the header with the Go package serviceid (or the C library). It decides by user or by "
            "group, and writes the user into its log.",
        ],
        "screen_title": "What the wiki gets (TLV 0xE0)",
        "screen": [
            "PROXY protocol v2, TLV 0xE0:",
            "{\"v\":1,",
            " \"network\":\"033bc0c0…\",",
            " \"service\":\"wiki.web2\",",
            " \"kind\":\"device\",",
            " \"device\":\"laptop\",",
            " \"login\":\"chris\",",
            " \"groups\":[\"staff\"]}",
        ],
        "cards": [
            {"text": "The proxy gives the identity only when the certificate of the tunnel confirms it. Else the kind "
             "is unknown: the backend reads it as \"no user\".", "style": "SURE"},
            {"text": "The identity is as strong as the host: root on web2 can write each identity to the backends "
             "of web2.", "style": "LIMIT"},
        ],
    },
    {
        "title": "Admin story 7: the network in git",
        "kicker": "doc/admin/config.md, ADR-0073",
        "person": "Ada and Ben want each change of the policy and the DNS records in git, with a review.",
        "steps": [
            "Ada exports the network: magrathea config export -out network.yaml. The file has the policy, the groups, "
            "the DNS records, the routes and more, but no secret.",
            "Ben changes the policy in the file. magrathea config plan network.yaml shows each change and the review. "
            "The plan changes nothing.",
            "Ben runs magrathea config propose network.yaml. The change set has the origin config: <commit>. Ada "
            "approves it with a step-up.",
            "Ada makes a proposer for the CI: magrathea admin proposer create -name ci -types policy,dns. The CI "
            "plans and proposes. It can not approve.",
            "Ada sets magrathea config manage policy,dns. A change of these types in another frontend waits as a "
            "proposal. Only a file or break-glass applies it.",
            "magrathea config status shows the drift: the changes that did not come from a file, with the revision "
            "and the author.",
        ],
        "screen_title": "What Ben sees",
        "screen": [
            "$ magrathea config plan network.yaml",
            "Base revision 41, document hash 9c1e…",
            "2 changes:",
            "  ~ policy",
            "  + dns wiki A 10.88.0.7",
            "Review: risk medium",
            "  group:staff gets tcp/443 on 1 host",
        ],
        "cards": [
            {"text": "A change set of a proposer applies only with the approval of an owner or admin, with a step-up "
             "for this change set.", "style": "SURE"},
            {"text": "The server nodes can not verify git. A managed scope does not prove that the file came from the "
             "repository or had a review.", "style": "LIMIT"},
        ],
    },
    {
        "title": "Admin story 8: a laptop without encryption",
        "kicker": "doc/admin/gatekeepers.md, ADR-0105",
        "person": "The device management system wonko knows which laptops have an encrypted disk. Magrathea does not.",
        "steps": [
            "Ada makes a gatekeeper for wonko: magrathea admin gatekeeper create -name wonko -group staff. The risk is "
            "critical, and an owner must take part. The token goes into the secret store of wonko.",
            "wonko finds that the disk of the laptop of Chris is not encrypted. It sends a signed verdict restrict. "
            "No person approves it.",
            "The old certificate of the laptop goes on the blocklist. The new one has only the group mg:restricted: "
            "the laptop reaches the API and the destinations for the repair.",
            "Chris reads the reason in magrathea status and turns on the disk encryption.",
            "wonko sends ok. The restriction ends, and the laptop has its groups again.",
            "If wonko is broken and restricts too many devices, the brake holds the rest until a person decides. Ada "
            "can exempt a device for at most 7 days.",
        ],
        "screen_title": "What Chris sees",
        "screen": [
            "$ magrathea status",
            "…",
            "Restricted:  restricted by wonko since",
            "  2027-01-02 10:00 (reason:",
            "  disk-unencrypted)",
            "Restricted:  Message of wonko, not",
            "  verified: Turn on the disk encryption.",
        ],
        "cards": [
            {"text": "A gatekeeper can only remove access, in its scope. It can not give access, and it can not restrict "
             "the last free device of the owners.", "style": "SURE"},
            {"text": "Magrathea does not examine the device. A verdict is only as good as the reports of the other "
             "system. Tested only with the client of Magrathea.", "style": "LIMIT"},
        ],
    },
]
for d in STORIES:
    story_slide(d)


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
    ["Immediate revocation", "yes (commit)", "revoke -local on the node"],
], [3.4, 1.4, 3.2], size=14, row_h=0.55,
      highlight={0: TEAL_LIGHT, 1: TEAL_LIGHT, 2: TEAL_LIGHT})
add_text(s, Inches(8.95), BODY_TOP, Inches(3.8), Inches(5.3), [
    "!hashicorp/raft + SQLite",
    "The Raft log has typed domain commands, not SQL.",
    "Each node applies them to its local SQLite.",
    "One node = cluster with one voter.",
    "Non-voters renew, but do not change the quorum.",
    "magrathea server recover after a permanent loss of quorum.",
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
    "The agent prevents routing loops (fwmark, excludeRoute).",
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

# 9f Monitoring
s = new_slide("Monitoring", "doc/admin/monitoring.md, ADR-0023")
table(s, MARGIN, BODY_TOP, Inches(6.6), ["Signal", "How"], [
    ["!Prometheus", "node 127.0.0.1:9464 (an optional bearer token), agent 127.0.0.1:9465"],
    ["!Logs", "JSON on stderr (journald). Each node keeps its last 5000 lines. The audit log is separate."],
    ["!OpenTelemetry", "OTLP/HTTP: the logs, the traces and the audit events of all nodes (a change of risk high)"],
    ["!Health", "/healthz, /readyz on both, and on the API port of the node"],
], [1.6, 5.0], size=13, row_h=0.75)
add_text(s, MARGIN, BODY_TOP + Inches(3.95), Inches(6.6), Inches(1.5), [
    "Exporters never block. Each node exports itself.",
    "No secrets; no names or emails in labels by default.",
    "User devices: metrics on 127.0.0.1; remote access only with a debug session.",
], size=14)
box(s, Inches(7.5), BODY_TOP, Inches(5.23), Inches(2.3),
    ["magrathea monitor (the device of an admin)",
     "logs, traces: the recent records of all nodes, with filters",
     "top: nodes, leader, quorum, staleness, renewals",
     "serve: Prometheus of all nodes on 127.0.0.1:9466"],
    fill=WHITE, line=NAVY, size=15, align=PP_ALIGN.LEFT)
add_text(s, Inches(7.5), BODY_TOP + Inches(2.55), Inches(5.23), Inches(2.8), [
    "Through the session of the user: the roles owner, admin, viewer, or monitor (only telemetry).",
    "The web GUI page Monitor shows the same data.",
    "Alert rules and a dashboard in contrib/monitoring/. Each alert links to its runbook.",
    "nix run .#monitoring-stack: a local Prometheus and Grafana.",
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
    ["G8", "Permanent loss of nodes or quorum", "Non-voters, magrathea server recover, restore from a backup."],
], [0.6, 5.0, 6.4], size=14, row_h=0.5)
add_text(s, MARGIN, BODY_TOP + Inches(4.75), W - 2 * MARGIN, Inches(0.6), [
    "NixOS VM tests: resilience-single (one node: the outage for B, kill -9 of the agent, a restart, offline longer than "
    "L, the clock ±30 min), cluster (3 nodes: a partition 2/1, the loss of 2 voters, server recover), restore, chaos."],
    size=14, color=GREY, bullets=False)

# 11 Security (1/2)
s = new_slide("Security (1/2): infrastructure", "plan 30, plan 39")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Threat", "Countermeasure", "State"], [
    ["Attacker gets access to a node / CA key", "One CA for each node; CA keys in a separate signer process, encrypted; the keys of the server process encrypted; CA rotation. HSM: Phase 9.", "done"],
    ["Unauthorized node joins the cluster", "Signed cluster manifest with a version (offline root by default).", "done"],
    ["Compromised node forges admin changes", "Change sets signed by users; the FSM verifies them (ADR-0027). Snapshots: checkpoints attested by the voters (ADR-0042).", "done"],
    ["One compromised node misleads devices", "Agents check a second node, a typed allowlist, freshness of the voters (ADR-0043).", "done"],
    ["False API caller", "Request signature with the device key, replay check, overlay source check.", "done"],
    ["Admin error or stolen admin account", "Revisions, rollback, audit, TOTP, passkeys; risk classes, four-eyes, step-up, approval requirements.", "done"],
    ["Change of the audit history", "Hash chain of the revisions.", "done"],
    ["Supply chain", "Reproducible Nix builds, minisign signatures, SBOMs, govulncheck. No cosign or SLSA.", "partly"],
    ["Attack on the public endpoint", "Only enrollment + agent API; the edge has no secret. Rate limits, API limits, alerts.", "done"],
    ["Isolated node issues to revoked devices", "After max_replica_staleness = B, the node stops all renewals.", "done"],
    ["Telemetry leaks data", "Metrics only on 127.0.0.1, optional token; no secrets, no names in labels.", "done"],
], [3.6, 6.8, 1.4], size=13, row_h=0.44)

# 11b Security (2/2)
s = new_slide("Security (2/2): clients, users and AI", "plan 30, plan 39")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Threat", "Countermeasure", "State"], [
    ["Stolen device", "Short lifetime, suspend, revoke + blocklist, the idle and confirmation limits. Keys in systemd credentials (TPM2) or the Android Keystore.", "done"],
    ["Leaked join token", "Hash only, expiry, uses, rate limits, audit.", "done"],
    ["Join link from an attacker", "Confirmation with the network fingerprint. Never automatic.", "done"],
    ["Malicious client or user override", "No control on the client: certificates, gateways, other hosts (ADR-0014).", "accepted"],
    ["False DNS answers in the overlay", "The agent answers the zone itself, from the signed configuration.", "done"],
    ["Prompt injection through MCP", "MCP only proposes. A human approves the diff, with a step-up for this change set.", "done"],
    ["Secrets go to the LLM provider", "Keys and tokens never go through MCP. Names and emails are hidden by default.", "accepted"],
    ["Abuse of the debug mode", "A debug grant that the user accepts, time limits, scopes, the session in the status, the end by the user, audit.", "done"],
    ["Device with only a bootstrap certificate", "Only the agent API (server check) and the API port (firewall).", "done"],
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
    "Packages for each platform: Nix, deb, rpm, apk, Homebrew, Scoop, the APK, OCI.",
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
    "Static Go binary (no cgo). The same binary in all formats. cgo only in the C libraries.",
    "check: tests, lint, NixOS VM tests, release build. VMs of Windows, OpenBSD, FreeBSD; a Mac.",
    "Release: binaries for Linux, macOS, Windows, OpenBSD, FreeBSD; deb, rpm, apk; the APK; SHA256SUMS, minisign.",
    "!Not used",
    "AppImage, Flatpak, Snap: no system service, no TUN.",
    "DMG: only for a later macOS .app.",
], size=15)
order = [("1", "Linux"), ("2", "Android"), ("3", "macOS, Windows, BSD")]
for i, (n, name) in enumerate(order):
    box(s, Inches(5.5) + i * Inches(2.45), BODY_TOP, Inches(2.3), Inches(0.75), [f"Platform stage {n} ✓", name],
        fill=TEAL_LIGHT, line=TEAL, size=14)
table(s, Inches(5.5), BODY_TOP + Inches(1.0), Inches(7.23), ["Channel stage", "Channels"], [
    ["!now", "GitHub Releases (binaries, packages, the APK, the C libraries), the apt and dnf repositories, a Homebrew tap, Scoop, the edge image on ghcr.io, the flake + NixOS module"],
    ["!later", "AUR, nixpkgs, homebrew-core, FreeBSD ports, F-Droid"],
    ["!delayed: purchase", "notarized macOS .pkg, signed MSI + winget, Google Play, iOS"],
], [1.6, 5.6], size=13, row_h=0.8,
      highlight={0: TEAL_LIGHT, 2: SAND_LIGHT})

# 14 Trade-offs
s = new_slide("Trade-offs and deficiencies", "what we accept")
table(s, MARGIN, BODY_TOP, W - 2 * MARGIN, ["Trade-off / deficiency", "Effect", "Mitigation"], [
    ["Outage budget against revocation speed", "Expiry revokes only after days", "blocklist for urgent cases"],
    ["Online CAs on many nodes", "Larger attack surface than an offline Nebula CA", "one CA for each node, offline root, HSM in Phase 9"],
    ["Renewals without quorum (AP)", "Isolated node can renew a revoked device", "max_replica_staleness, revoke -local"],
    ["Admin writes need quorum", "No changes during a large outage", "the fleet continues to operate"],
    ["Central configuration", "One error can go to all hosts", "invariants, rollback, canary (G7)"],
    ["Go instead of Rust", "Weaker type and memory safety", "linters, fuzzing, tests"],
    ["Own Raft state machine", "More code to test", "NixOS VM tests, chaos test"],
    ["Delayed platforms", "Warnings on macOS/Windows; no iOS, no Play", "Homebrew, Scoop, the APK on GitHub"],
    ["Nebula assumptions", "The design can change with Nebula", "spikes, patches in third_party (ADR-0040)"],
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
add_text(s, MARGIN, BODY_TOP + Inches(4.4), W - 2 * MARGIN, Inches(1.2), [
    "The changes of each release are in CHANGELOG.md. The findings of the security rounds and their fixes are in "
    "plan 30: a security round before each release, the last one SR-2027-01-02 for 0.60.",
    "Later: MDM investigation (ADR-0018). Delayed until purchase: notarized macOS .pkg, signed MSI + winget, Google Play, "
    "iOS (ADR-0011)."],
    size=14, color=GREY, bullets=False)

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
    ["0104", "The identity of the caller from the certificate", "Accepted"],
    ["0105", "An external gatekeeper can restrict a device", "Accepted"],
    ["0106", "magrathea workload run", "Accepted"],
]
ncol = 4
per = (len(rows) + ncol - 1) // ncol
col_w = (W - 2 * MARGIN - Inches(0.2) * (ncol - 1)) / ncol
for i in range(ncol):
    part = rows[i * per:(i + 1) * per]
    table(s, MARGIN + i * (col_w + Inches(0.2)), BODY_TOP, col_w, ["ADR", "Title", "Status"], part,
          [0.44, 1.9, 0.76], size=7, row_h=0.17, margin_tb=0.01,
          highlight={j: (TEAL_LIGHT if r[2] == "Accepted" else (CORAL_LIGHT if r[2] == "Proposed" else SAND_LIGHT))
                     for j, r in enumerate(part)})

# 17 Open questions
s = new_slide("Open questions", "plans/06")
add_text(s, MARGIN, BODY_TOP, Inches(5.9), Inches(5.3), [
    "!The conference field test (392–394)",
    "On the branch field-test (plan 49): the probe first.",
    "!The conntrack flaws of Nebula (130, 674)",
    "A firewall reload does not stop a running flow when the next packet goes in the other direction "
    "(ADR-0040, patch 0001).",
    "An open connection continues after the peer lost the group of the rule (patch 0004).",
    "Reported to Nebula by the owner (pull requests 2132 and 2174); the patches stay until a release of Nebula has the "
    "fixes.",
], size=15)
add_text(s, Inches(6.9), BODY_TOP, Inches(5.9), Inches(5.3), [
    "!Open: questions 526 to 533 (post-quantum, parked)",
    "678 questions on main: the decisions are in the plans and in ADR-0001 to ADR-0106.",
    "The findings of SR-2027-01-02 are all in 0.60 (question 676).",
    "!Ideas",
    "The ideas in ideas/ are for a later time (ADR-0031); they do not change a decision.",
    "!Next",
    "Phase 9, hardening (plan 05).",
], size=15)

# 18 Current state
s = new_slide("Current state", DATE)
y = row(s, 1.45, [
    ("Phases 1 to 8", ["Releases 0.2 to 0.60. The changes of each release are in CHANGELOG.md."], SURE),
    ("Platforms", ["Linux, Android, macOS, Windows, OpenBSD and FreeBSD as a device. Linux, OpenBSD and FreeBSD as a "
                   "server node."], DEVICE),
    ("Frontends", ["CLI, TUI, web GUI, MCP, the tray and the Android app. Each function is in each frontend."], ORG),
], size=15)
y = row(s, y + 0.2, [
    ("Tests", ["VM tests of NixOS, an Android emulator, a browser, VMs of Windows, OpenBSD and FreeBSD, the unit tests "
               "on a Mac. The exit tests of the phases run on real networks and phones (plan 14)."], PLAIN),
    ("Releases", ["Signed tarballs, packages (deb, rpm, apk) and repositories, the APK, the edge image, Homebrew and "
                  "Scoop. The repository is public. A security round before each release (plan 30)."], PLAIN),
], size=15)
y = row(s, y + 0.2, [
    ("Next", ["Phase 9: hardening (plan 05). A cleanup release that removes old formats (IDEA-0072 to IDEA-0075)."],
     OPEN),
    ("Limits now", ["No independent security audit. The macOS and Windows builds are not signed. The soft release "
                    "is for friends and early users."], LIMIT),
], size=15)

out = sys.argv[1] if len(sys.argv) > 1 else "magrathea.pptx"
prs.save(out)
print(f"wrote {out} ({_slide_no} slides)")
