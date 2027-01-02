# The gallery of the web GUI: headless Chromium (Selenium) opens each page of the GUI that the test TestGallery serves
# (internal/gui/gallery_test.go, a fake backend with example data), submits one form of each kind (to show its review
# page), takes screenshots in some widths, and runs automatic checks of the layout.
# Usage: gallery.py <url of the GUI> <output directory> [widths, default 1440,1024,390]
# Output: <dir>/<width>/<nn>-<name>.png, <dir>/findings.txt (the automatic checks), <dir>/index.txt.
import base64
import json
import os
import re
import sys
import time

from selenium import webdriver
from selenium.webdriver.chrome.service import Service

url, out = sys.argv[1], sys.argv[2]
widths = [int(w) for w in (sys.argv[3] if len(sys.argv) > 3 else "1440,1024,390").split(",")]
dark = os.environ.get("GALLERY_DARK") == "1"
max_height = 16000  # Advanced is long; Chromium can capture up to 16384 px

PAGES = ["/dashboard", "/device", "/account", "/credentials", "/devices", "/users", "/groups", "/invitations",
         "/certificates", "/audit", "/changes", "/policy", "/policy/edit", "/dns", "/routes", "/exits", "/topology",
         "/profiles", "/settings", "/debug", "/advanced", "/login", "/wireguard",
         "/gatekeepers",  # plan 79
         "/services", "/workloads", "/kubernetes",  # plan 77: the mode of the identity and identity: strict
         # Plan 68: the network access of this device (gallery-access) and the notice after a login (gallery-login);
         # TestGallery selects the variant from the query (galleryHandler in internal/gui/gallery_test.go).
         "/device?gallery-access=info", "/device?gallery-access=warning", "/device?gallery-access=ended",
         "/device?gallery-access=noanswer", "/device?gallery-access=other", "/device?gallery-access=disconnect",
         "/device?gallery-access=restricted",  # plan 79: the causes of a restriction
         "/account?gallery-access=warning", "/account?gallery-access=ended", "/account?gallery-access=noanswer",
         "/device?gallery-login=confirmed", "/device?gallery-login=not-necessary", "/device?gallery-login=auth-time",
         "/device?gallery-login=no-quorum"]
# The forms that end the session or the device, or that the fake can not show.
SKIP_ACTIONS = re.compile(r"/(device/forget|devices/left|logout|webauthn/|login$|auth$)")

# The checks in the page (JavaScript): each returns a list of texts.
CHECKS = r"""
const out = [];
const vw = document.documentElement.clientWidth;
const txt = document.body.innerText;
const lit = txt.split('\n').filter(l => l.includes('\\n'));
lit.slice(0, 5).forEach(l => out.push('literal \\n in the text: ' + l.trim().slice(0, 160)));
if (document.documentElement.scrollWidth > vw + 1)
  out.push('horizontal overflow of the page: ' + document.documentElement.scrollWidth + ' > ' + vw);
const desc = e => e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') +
  (e.className && typeof e.className === 'string' ? '.' + e.className.trim().split(/\s+/).join('.') : '');
const seen = new Set();
const inScroller = e => { for (let a = e.parentElement; a && a !== document.body; a = a.parentElement) {
  const ox = getComputedStyle(a).overflowX; if (ox === 'auto' || ox === 'scroll') return true; } return false; };
for (const e of document.querySelectorAll('body *')) {
  const cs = getComputedStyle(e);
  if (cs.display === 'none' || cs.visibility === 'hidden' || e.closest('details:not([open])') && e.tagName !== 'SUMMARY') continue;
  const r = e.getBoundingClientRect();
  if (r.width === 0 || r.height === 0) continue;
  const pr = e.parentElement && e.parentElement.getBoundingClientRect();
  if (r.right > vw + 1 && !(pr && pr.right > vw + 1) && !inScroller(e)) {
    const k = 'out ' + desc(e);
    if (!seen.has(k)) { seen.add(k); out.push('outside the viewport (' + Math.round(r.right) + ' > ' + vw + '): ' + desc(e) + ' "' + (e.innerText || '').trim().slice(0, 60) + '"'); }
  }
  if (e.classList.contains('sr') || r.width <= 1 && r.height <= 1) continue; // visually hidden
  // A form field scrolls its own value: not a cut text.
  if (!['INPUT', 'TEXTAREA', 'SELECT'].includes(e.tagName) &&
      (cs.overflowX === 'hidden' || cs.overflowX === 'clip' || cs.textOverflow === 'ellipsis') && e.scrollWidth > e.clientWidth + 1) {
    const k = 'clip ' + desc(e);
    if (!seen.has(k)) { seen.add(k); out.push('cut text: ' + desc(e) + ' "' + (e.innerText || '').trim().slice(0, 60) + '"'); }
  }
  // A narrow box with much text (for example a review in a small column).
  const own = [...e.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent).join('').trim();
  if (own.length > 80 && r.width < Math.min(260, vw * 0.4) && vw > 700) {
    const k = 'narrow ' + desc(e);
    if (!seen.has(k)) { seen.add(k); out.push('narrow text box (' + Math.round(r.width) + ' px): ' + desc(e) + ' "' + own.slice(0, 60) + '"'); }
  }
}
for (const e of document.querySelectorAll('button, a[href], input:not([type=hidden]), select, textarea')) {
  // An SVG link has no innerText: its name is its text (textContent) or its <title>.
  const t = e.querySelector && e.querySelector('title');
  const name = (e.getAttribute('aria-label') || e.innerText || e.textContent || e.value || e.title || (t && t.textContent) || '').trim();
  const lab = e.id && document.querySelector('label[for="' + e.id + '"]');
  if (!name && !lab && !e.closest('label') && e.type !== 'submit') out.push('control without a name: ' + desc(e));
}
return out;
"""


def browser():
    o = webdriver.ChromeOptions()
    o.binary_location = os.environ["CHROMIUM"]
    for a in ("--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--hide-scrollbars",
              "--force-device-scale-factor=1"):
        o.add_argument(a)
    if dark:
        o.add_argument("--force-dark-mode")
        o.add_argument("--blink-settings=preferredColorScheme=0")
    return webdriver.Chrome(service=Service(os.environ["CHROMEDRIVER"]), options=o)


d = browser()
# The clock of the pages (the time of the last update) is the clock of the fake: 2026-11-27 12:00 UTC, as TestGallery.
d.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {"source": r"""
(() => { const T = Date.UTC(2026, 10, 27, 12, 0, 0), t0 = performance.now(), R = Date;
  class D extends R { constructor(...a) { if (a.length) super(...a); else super(T + performance.now() - t0); }
    static now() { return T + performance.now() - t0; } }
  window.Date = D; })();"""})
d.get(url)
for _ in range(100):
    if "/s/" in d.current_url and not d.current_url.endswith("#") and "secret" not in d.current_url:
        break
    time.sleep(0.1)
time.sleep(1)
base = re.sub(r"(/s/[^/]+/).*", r"\1", d.current_url)
print("gallery: base", base, flush=True)

findings = []
index = []


def settle():
    for _ in range(50):
        if d.execute_script("return document.readyState") == "complete":
            break
        time.sleep(0.1)
    time.sleep(0.3)


def viewport(width, height=900):
    d.execute_cdp_cmd("Emulation.setDeviceMetricsOverride",
                      {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 600})


def shoot(name, width, top=True):
    """A screenshot of the full page (the DevTools protocol: headless Chromium cuts a window at the screen). top: scroll
    to the top first, so that a sticky bar is at the top of the shot (restoreForm and anchors scroll the page)."""
    settle()
    if top:
        d.execute_script("window.scrollTo(0, 0)")
        time.sleep(0.1)
    for f in d.execute_script(CHECKS):
        findings.append(f"{width}\t{name}\t{f}")
    m = d.execute_cdp_cmd("Page.getLayoutMetrics", {})
    h = min(max_height, int(m["cssContentSize"]["height"]) + 1)
    shot = d.execute_cdp_cmd("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": True,
                                                         "clip": {"x": 0, "y": 0, "width": width, "height": h, "scale": 1}})
    os.makedirs(f"{out}/{width}", exist_ok=True)
    with open(f"{out}/{width}/{name}.png", "wb") as fh:
        fh.write(base64.b64decode(shot["data"]))


def page(path):
    d.get(base + path.lstrip("/"))
    settle()


n = 0
for p in PAGES:
    n += 1
    name = f"{n:02d}-{re.sub(r'[^A-Za-z0-9]+', '-', p.strip('/')) or 'start'}"
    for w in widths:
        viewport(w)
        page(p)
        shoot(name, w)
    index.append(f"{name}\tGET {p}\t{d.current_url.replace(base, '/')}")
    print("gallery:", name, flush=True)
    # The same page with each <details> open (the actions of the rows, the folded sections).
    if "?" not in p and d.execute_script("return document.querySelectorAll('details:not([open])').length") > 0:
        for w in widths:
            viewport(w)
            page(p)
            d.execute_script("document.querySelectorAll('details').forEach(e => e.open = true)")
            shoot(name + "-open", w)
        index.append(f"{name}-open\tGET {p}, each <details> open\t{d.current_url.replace(base, '/')}")
        print("gallery:", name + "-open", flush=True)

# One form of each kind: the action with the IDs as {id}.
forms = {}
for p in PAGES:
    page(p)
    for f in d.execute_script("""return [...document.querySelectorAll('form')].map((f, i) => ({i: i,
        action: new URL(f.getAttribute('action') || location.href, location.href).pathname, method: (f.method || 'get').toLowerCase()}))"""):
        if f["method"] != "post":
            continue
        act = re.sub(r"^.*?/s/[^/]+", "", f["action"])
        if SKIP_ACTIONS.search(act):
            continue
        kind = re.sub(r"/(dev|usr|grp|nod|chg|rec|rte|ext|prf|tok|idp|edg|whk)_[^/]+", "/{id}", act)
        kind = re.sub(r"/\d+(/|$)", r"/{n}\1", kind)
        if kind not in forms:
            forms[kind] = (p, f["i"])

FILL = r"""
const f = document.querySelectorAll('form')[arguments[0]];
for (const e of f.querySelectorAll('input, select, textarea')) {
  if (e.type === 'hidden' || e.type === 'submit' || e.disabled) continue;
  if (e.tagName === 'SELECT') { if (!e.value && e.options.length > 1) e.selectedIndex = 1; continue; }
  if (e.type === 'checkbox' || e.type === 'radio') continue;
  if (e.value) continue;
  if (e.type === 'number') e.value = e.min || '1';
  else if (e.type === 'password') e.value = 'pw';
  else if (/code/.test(e.name)) e.value = '123456';
  else if (/cidr|network|route/.test(e.name)) e.value = '192.168.10.0/24';
  else if (/addr|ip/.test(e.name)) e.value = '10.87.0.20';
  else if (/url/.test(e.name)) e.value = 'https://hooks.example.org/magrathea';
  else if (e.required || e.tagName === 'TEXTAREA') e.value = 'example';
}
const b = f.querySelector('button[type=submit], button:not([type]), input[type=submit]');
if (b) b.click(); else f.submit();
"""
for kind, (p, i) in sorted(forms.items()):
    n += 1
    name = f"{n:02d}-post{kind.replace('/', '-').replace('{', '').replace('}', '')}"
    viewport(widths[0])
    page(p)
    d.execute_script(FILL, i)
    settle()
    after = d.current_url.replace(base, "/")
    for w in widths:
        viewport(w)
        shoot(name, w)
    index.append(f"{name}\tPOST {kind} (from {p})\t{after}")
    print("gallery:", name, "->", after, flush=True)

# The progress of a form that sends (gui.js sending): the text "Sending …" next to its button.
n += 1
name = f"{n:02d}-sending"
for w in widths:
    viewport(w)
    page("/devices?open=dev_laptop")  # the panel of one row has its forms
    found = d.execute_script("""const f = [...document.querySelectorAll('form')].find(x => /\\/rename$/.test(x.getAttribute('action')));
      if (!f) return false;
      for (let e = f.closest('details'); e; e = e.parentElement && e.parentElement.closest('details')) e.open = true;
      sending(f, f.querySelector('button'));
      return true;""")
    if found:
        shoot(name, w)
index.append(f"{name}\tthe progress of a form that sends (/devices, rename)\t/devices?open=dev_laptop")
print("gallery:", name, flush=True)

# The updates of a page must keep what the user sees and does: a refused form (the error, its copy next to the form
# and the values), an open panel of a row, and a notice. Each wait is the interval of the page (data-refresh) and 1.5
# seconds; an update that has no change is an answer 304, so "updated" counts the requests of the update.
UPDATE_WAIT = r"""
const e = document.querySelector('[data-refresh]');
return e ? Number(e.dataset.refresh) : 5;
"""
UPDATE_COUNT = r"""
return performance.getEntriesByType('resource').filter(r => new URL(r.name).pathname === location.pathname).length;
"""


def wait_update():
    time.sleep(d.execute_script(UPDATE_WAIT) + 1.5)


UPDATE_SETUP = r"""
sessionStorage.setItem('magrathea-form', JSON.stringify(arguments[0]));
"""
UPDATE_STATE = r"""
const f = document.querySelectorAll('form')[arguments[0]];
return {error: !!document.querySelector('.error'), near: !!document.querySelector('.near-form'),
  value: f ? (f.querySelector('input[name=name]') || {}).value : null,
  open: document.querySelectorAll('td.actions details[open]').length,
  notice: !!document.querySelector('.notice')};
"""
viewport(widths[0])
page("/devices")
i = d.execute_script("""return [...document.querySelectorAll('form')].findIndex(f => /\\/rename$/.test(f.getAttribute('action')))""")
if i >= 0:
    act = d.execute_script("return document.querySelectorAll('form')[arguments[0]].getAttribute('action')", i)
    # A refused rename: the values of the form in sessionStorage (as the submit handler of gui.js), then the error.
    d.execute_script(UPDATE_SETUP, {"page": d.execute_script("return location.pathname"), "index": i, "action": act,
                                    "values": [[0, "kept-name"]]})
    d.get(base + "devices?error=" + "A+test+error+of+the+gallery")
    settle()
    before = d.execute_script(UPDATE_STATE, i)
    wait_update()
    after = d.execute_script(UPDATE_STATE, i)
    print("gallery: update with an error:", before, "->", after, flush=True)
    for k in ("error", "near", "value", "open"):
        if before[k] and before[k] != after[k]:
            findings.append(f"{widths[0]}\tupdate\tthe update removed {k} of a refused form: {before[k]} -> {after[k]}")
# An open panel of a row and a notice.
d.get(base + "devices?notice=" + "A+test+notice+of+the+gallery")
settle()
d.execute_script("const s = document.querySelector('td.actions details summary'); if (s) s.click();")
before = d.execute_script(UPDATE_STATE, -1)
wait_update()
after = d.execute_script(UPDATE_STATE, -1)
print("gallery: update with an open panel:", before, "->", after, flush=True)
for k in ("open", "notice"):
    if before[k] and before[k] != after[k]:
        findings.append(f"{widths[0]}\tupdate\tthe update removed {k}: {before[k]} -> {after[k]}")
# A notice alone: the update runs (a marker in main goes away), and the notice stays.
d.get(base + "devices?notice=" + "A+test+notice+of+the+gallery")
settle()
requests = d.execute_script(UPDATE_COUNT)
wait_update()
updated = d.execute_script(UPDATE_COUNT) > requests
after = d.execute_script(UPDATE_STATE, -1)
print("gallery: update with a notice: updated", updated, "->", after, flush=True)
if not updated:
    findings.append(f"{widths[0]}\tupdate\tthe page /devices did not update in its interval")
elif not after["notice"]:
    findings.append(f"{widths[0]}\tupdate\tthe update removed the notice")

with open(f"{out}/findings.txt", "w") as fh:
    fh.write("\n".join(findings) + "\n")
with open(f"{out}/index.txt", "w") as fh:
    fh.write("\n".join(index) + "\n")
print(f"gallery: {n} screens, {len(findings)} automatic findings in {out}", flush=True)
d.quit()
