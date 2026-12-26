# The browser of the VM test gui (plans/29): headless Chromium through Selenium, against `magrathea gui`.
# Usage: gui-driver <url of magrathea gui> <password> <totp secret file> <used code> <file for the join text>
# It prints each step; an exception (with the page source) fails the test.
import http.server
import os
import socket
import subprocess
import threading
import sys
import time
import urllib.error
import urllib.request

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.common.virtual_authenticator import VirtualAuthenticatorOptions
from selenium.common.exceptions import StaleElementReferenceException, WebDriverException
from selenium.webdriver.support import expected_conditions as ec
from selenium.webdriver.support.ui import Select, WebDriverWait


def replaced(err):
    """A navigation replaced the element: Chromium reports it as stale, or (some versions) as a node that does not
    belong to the document."""
    return isinstance(err, StaleElementReferenceException) or "does not belong to the document" in str(err)


url, password, secret_file, used_code, join_out = sys.argv[1:6]
used = set(used_code.split(","))  # the codes that the test used already


def totp():
    """A TOTP code that was not used yet (the node refuses a replay)."""
    while True:
        code = subprocess.run(["oathtool", "--totp", "-b", open(secret_file).read().strip()], capture_output=True,
                              text=True, check=True).stdout.strip()
        if code not in used:
            used.add(code)
            return code
        time.sleep(3)


def browser():
    o = webdriver.ChromeOptions()
    o.binary_location = os.environ["CHROMIUM"]
    for a in ("--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"):
        o.add_argument(a)
    drv = webdriver.Chrome(service=Service(os.environ["CHROMEDRIVER"]), options=o)
    # Under the load of the full check (about 20 VMs at the same time), the first page of a new browser can take
    # longer than the 120 s of the HTTP client of Selenium (a failure of check, 2026-11-28).
    drv.command_executor._client_config.timeout = 600
    drv.set_page_load_timeout(600)
    return drv


def step(text):
    print(f"gui-driver: {text}", flush=True)


d = browser()
wait = WebDriverWait(d, 30)


def until(cond):
    try:
        wait.until(cond)
    except Exception:
        print(d.current_url)
        print(d.page_source)
        raise


def click(css):
    """Click when the element is there; again when a navigation replaced the page in between."""
    for _ in range(10):
        try:
            WebDriverWait(d, 30).until(ec.element_to_be_clickable((By.CSS_SELECTOR, css))).click()
            return
        except WebDriverException as err:
            if not replaced(err):
                raise
            time.sleep(0.5)
    raise RuntimeError("no stable element " + css)


def text_present(t):
    def has(drv):
        try:
            return t in drv.find_element(By.TAG_NAME, "body").text
        except WebDriverException as err:  # the page changed between the find and the text: look again
            if not replaced(err):
                raise
            return False

    try:
        wait.until(has)
    except Exception:
        print(d.page_source)
        raise


try:
    step("start: the secret of the link becomes the cookie")
    d.get(url)
    wait.until(ec.url_matches(r"/s/[^/?]+/device$"))
    assert "#" not in d.current_url, d.current_url
    text_present("This device")
    text_present("laptop")
    text_present("Log in")
    # HttpOnly: invisible to the scripts of the page, but WebDriver sees it.
    c = d.get_cookie("magrathea_gui")
    assert c and c["httpOnly"] and c["sameSite"] == "Strict", c
    gpath = url.split("#")[0].split(":", 2)[2].split("/", 1)[1]
    assert c["path"] == "/" + gpath and gpath.startswith("s/"), (c, gpath)

    step("F40: another web server on localhost does not get the cookie of the GUI")
    seen = []

    class Spy(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Cookie", "")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"spy")

        def log_message(self, *args):
            pass

    spy = http.server.ThreadingHTTPServer(("127.0.0.1", 8099), Spy)
    threading.Thread(target=spy.serve_forever, daemon=True).start()
    for p in ("/", "/device", "/s/guess/device"):
        d.get("http://localhost:8099" + p)
    spy.shutdown()
    print(seen, flush=True)
    assert len(seen) >= 3 and not any("magrathea_gui" in c for _, c in seen), seen
    d.get(url.split("#")[0] + "device")
    text_present("This device")

    step("the page loads only the script and the style of the GUI")
    scripts = [s.get_attribute("src") for s in d.find_elements(By.TAG_NAME, "script")]
    assert len(scripts) == 1 and scripts[0].endswith("/static/gui.js"), scripts

    step("add a device without a session: the login first")
    d.find_element(By.CSS_SELECTOR, "form[action$='/add-device'] button").click()
    wait.until(ec.url_contains("/login"))
    d.find_element(By.NAME, "password").send_keys(password)
    d.find_element(By.NAME, "code").send_keys(totp())
    d.find_element(By.CSS_SELECTOR, "form[action$='/login'] button").click()
    wait.until(ec.url_matches(r"/s/[^/?]+/device$"))
    text_present("session until")

    step("add a device: the review, then the QR code and the join text")
    d.find_element(By.CSS_SELECTOR, "form[action$='/add-device'] button").click()
    wait.until(ec.url_contains("/review/"))
    text_present("Review: risk low")
    text_present("active at once (mode auto)")
    d.find_element(By.CSS_SELECTOR, "button[value='apply']").click()
    text_present("Scan the code with the new device")
    svg = d.find_elements(By.CSS_SELECTOR, ".qrbox svg")
    assert len(svg) == 1, "no QR code"
    d.find_element(By.TAG_NAME, "summary").click()
    join = d.find_element(By.CSS_SELECTOR, "pre.wrap").text.strip()
    assert join.startswith("MGJ1:"), join
    with open(join_out, "w") as f:
        f.write(join + "\n")
    link = d.find_element(By.LINK_TEXT, "Download the join file").get_attribute("href")
    assert "/join" in link, link

    step("the updates: the page asks for its main part again")
    d.get(url.split("#")[0] + "device")
    text_present("This device")
    before = d.execute_script("return document.getElementById('main').innerHTML")
    d.execute_script("document.getElementById('main').insertAdjacentHTML('beforeend', '<p id=marker>old</p>')")
    WebDriverWait(d, 20).until(lambda drv: not drv.find_elements(By.ID, "marker"))
    assert "This device" in d.execute_script("return document.getElementById('main').innerHTML"), before

    base = url.split("#")[0]

    def apply_review(expect):
        """Apply the review page; fill the step-up form when the page has one."""
        wait.until(ec.url_contains("/review/"))
        if d.find_elements(By.NAME, "password"):
            step("the review asks for the step-up")
            d.find_element(By.NAME, "password").send_keys(password)
            d.find_element(By.NAME, "code").send_keys(totp())
        typed = d.find_elements(By.CSS_SELECTOR, "form input[name='confirm']")
        if typed:
            step("the review asks for the name of the object (a critical change without a second approver)")
            typed[0].send_keys(typed[0].find_element(By.XPATH, "..").find_element(By.TAG_NAME, "strong").text)
        d.find_element(By.CSS_SELECTOR, "button[value='apply']").click()
        text_present(expect)

    def row_actions(name):
        """Open the actions of the row of a device: the script moves the panel into a row of the full width below
        the row (tr.panel-row; the GUI review of 2026-12-04). It returns that row."""
        row = d.find_element(By.XPATH, f"//tr[td[1][normalize-space()='{name}']]")
        row.find_element(By.TAG_NAME, "summary").click()
        return wait.until(lambda _: row.find_element(By.XPATH, "following-sibling::tr[1][contains(@class, 'panel-row')]"))

    step("the badge and the tabs of an owner")
    text_present("1 waiting device")
    step("the start page of an owner is the dashboard: the work that waits, the navigation in groups")
    d.get(base)
    wait.until(ec.url_matches(r"/s/[^/?]+/dashboard$"))
    text_present("Pending work")
    text_present("tablet")
    cur = d.find_element(By.CSS_SELECTOR, "nav.side a[aria-current='page']")
    assert cur.text == "Dashboard", cur.text
    groups = [g.text.lower() for g in d.find_elements(By.CSS_SELECTOR, "nav.side h2.group")]
    assert groups == ["my device", "network", "people", "security", "advanced"], groups
    step("the layout: the navigation on the left; on a narrow window above the page (CSS only)")
    d.set_window_size(1280, 900)
    nav, main = d.find_element(By.CSS_SELECTOR, "nav.side"), d.find_element(By.ID, "main")
    assert main.rect["x"] >= nav.rect["x"] + nav.rect["width"], (nav.rect, main.rect)
    d.set_window_size(600, 900)
    nav, main = d.find_element(By.CSS_SELECTOR, "nav.side"), d.find_element(By.ID, "main")
    assert main.rect["y"] >= nav.rect["y"] + nav.rect["height"], (nav.rect, main.rect)
    d.set_window_size(1280, 900)
    d.find_element(By.LINK_TEXT, "Devices").click()
    wait.until(ec.url_matches(r"/devices$"))
    text_present("tablet")

    step("approve the pending tablet: the verification code, the review, the step-up")
    row = row_actions("tablet")
    assert "Verification code" in row.text, row.text
    row.find_element(By.CSS_SELECTOR, "form[action$='/approve'] button").click()
    wait.until(ec.url_contains("/review/"))
    text_present("Compare the verification code")
    apply_review("Approve device tablet: applied, revision")

    step("rename the tablet")
    d.get(base + "devices")
    row = row_actions("tablet")
    name = row.find_element(By.CSS_SELECTOR, "form[action$='/rename'] input[name='name']")
    name.clear()
    name.send_keys("tablet2")
    row.find_element(By.CSS_SELECTOR, "form[action$='/rename'] button").click()
    apply_review("Rename device tablet to tablet2: applied, revision")

    step("edit the policy: the text area, the review, apply")
    d.find_element(By.LINK_TEXT, "Policy").click()
    text_present("revision")
    d.find_element(By.LINK_TEXT, "Edit").click()
    area = d.find_element(By.NAME, "text")
    area.send_keys(Keys.CONTROL, Keys.END)
    area.send_keys("\nallow from user:alice to device:tablet2 icmp\n")
    d.find_element(By.CSS_SELECTOR, "form.editor button[type='submit']").click()
    text_present("Set the policy")
    apply_review("Set the policy: applied, revision")
    text_present("allow from user:alice to device:tablet2 icmp")

    step("the other admin pages")
    for tab, want in (("Users", "alice"), ("Groups", "Groups"), ("Certificates", "tablet2"), ("Audit", "device"),
                      ("Changes", "No proposals")):
        d.find_element(By.LINK_TEXT, tab).click()
        text_present(want)

    def create(tab, summary, fields=None, selects=None, checks=()):
        """Open the page, open the create form with the summary, fill it and submit it."""
        d.find_element(By.LINK_TEXT, tab).click()
        box = d.find_element(By.XPATH, f"//details[@class='create'][summary[normalize-space()='{summary}']]")
        box.find_element(By.TAG_NAME, "summary").click()
        form = box.find_element(By.TAG_NAME, "form")
        for name, value in (fields or {}).items():
            el = form.find_element(By.NAME, name)
            el.clear()
            el.send_keys(value)
        for name, value in (selects or {}).items():
            Select(form.find_element(By.NAME, name)).select_by_visible_text(value)
        for name in checks:
            form.find_element(By.NAME, name).click()
        form.find_element(By.CSS_SELECTOR, "button[type='submit']").click()

    step("release 0.16: the daily admin pages (DNS, routes, exit nodes, profiles and tokens, users, settings)")
    create("DNS", "Add a record", {"name": "wiki", "value": "10.87.0.99"}, {"type": "A"})
    apply_review("Add the DNS record wiki A 10.87.0.99 (TTL 300 s): applied, revision")
    text_present("wiki")
    create("Routes", "Add a route", {"name": "office", "cidrs": "192.168.2.0/24"})
    apply_review("Add the route office: applied, revision")
    create("Exit nodes", "Add an exit node", {"name": "home", "host": "tablet2"})
    apply_review("Add the exit node home: applied, revision")
    create("Profiles and tokens", "Add a profile", {"name": "servers", "budget": "72h"}, {"mode": "holding"})
    apply_review("Add the profile servers: applied, revision")
    create("Profiles and tokens", "Make a join token", {"target": "servers", "uses": "2", "valid": "2d"},
           {"kind": "profile", "mode": "holding"})
    apply_review("A join token for the profile servers, 2 uses, valid 2 days")
    text_present("Download the join file")
    create("Users", "Add a user", {"login": "carol", "name": "Carol"}, checks=("role-viewer",))
    apply_review("Add the user carol: applied, revision")
    create("Client settings", "Set a setting", {"value": "corp.internal"}, {"layer": "network", "key": "dns.search"})
    apply_review("Setting dns.search of the network: corp.internal: applied, revision")
    step("release 0.16.1: a group in the GUI, the groups of a device, an exit offer for the group")
    create("Groups", "Add a group", {"name": "remote"})
    apply_review("Add the group remote: applied, revision")
    d.get(base + "devices")
    row = row_actions("tablet2")
    g = row.find_element(By.CSS_SELECTOR, "form[action$='/groups'] input[name='groups']")
    g.clear()
    g.send_keys("remote")
    row.find_element(By.CSS_SELECTOR, "form[action$='/groups'] button").click()
    apply_review("Groups of the device tablet2: applied, revision")
    create("Exit nodes", "Set an offer", {"target": "remote", "exits": "home"}, {"kind": "group", "mode": "optional"})
    apply_review("The exit node offer of the group remote: optional: applied, revision")

    step("release 0.16.1: the credentials page (new recovery codes with the session and the step-up)")
    d.get(base + "credentials")
    text_present("Change the password")
    d.find_element(By.CSS_SELECTOR, "form[action$='/credentials/recovery'] button").click()
    text_present("Recovery codes")

    step("release 0.16: Advanced (the server nodes; a change of the device features)")
    d.find_element(By.LINK_TEXT, "Advanced").click()
    text_present("These changes affect the whole network")
    text_present("Server nodes")
    features = d.find_element(By.ID, "features")  # the sections of Advanced are closed when nothing needs attention
    if features.get_attribute("open") is None:
        features.find_element(By.TAG_NAME, "summary").click()
    q = d.find_element(By.CSS_SELECTOR, "form[action$='/advanced/features'] input[name='quota']")
    q.clear()
    q.send_keys("80")
    d.find_element(By.CSS_SELECTOR, "form[action$='/advanced/features'] button[type='submit']").click()
    apply_review("Device features: quota 80 %, grace period 10d: applied, revision")
    d.find_element(By.LINK_TEXT, "Changes").click()
    text_present("the history is complete.")
    d.find_element(By.XPATH, "//h2[normalize-space()='Revisions']/following::table[1]//summary").click()
    text_present("Roll back")

    step("plan 55: the page Monitor (the server nodes, the logs) and the network document (export, plan)")
    d.find_element(By.LINK_TEXT, "Monitor").click()
    text_present("Server nodes")
    text_present("Live view")
    d.find_element(By.CSS_SELECTOR, "button[name='show'][value='logs']").click()
    wait.until(ec.url_contains("show=logs"))
    text_present("Logs and traces")
    d.find_element(By.LINK_TEXT, "Configuration").click()
    text_present("Plan and propose")
    doc = d.execute_async_script(
        "const done = arguments[arguments.length - 1];"
        "fetch(arguments[0] + 'config/export?types=dns').then(r => r.text()).then(done);", base)
    assert "dns" in doc, doc
    area = d.find_element(By.NAME, "document")
    d.execute_script("arguments[0].value = arguments[1]", area, doc)
    d.find_element(By.CSS_SELECTOR, "form[action$='/config/plan'] button[type='submit']").click()
    text_present("No change: the network is the document")

    step("passkeys: a virtual authenticator (CTAP2, user verification), register on the page Account")
    o = VirtualAuthenticatorOptions()
    o.protocol = VirtualAuthenticatorOptions.Protocol.CTAP2
    o.transport = VirtualAuthenticatorOptions.Transport.USB
    o.has_resident_key = True
    o.has_user_verification = True
    o.is_user_verified = True
    o.is_user_consenting = True
    d.add_virtual_authenticator(o)
    d.get(base + "account")
    text_present("Passkeys")
    if d.find_elements(By.CSS_SELECTOR, "form[action$='/account/step-up']"):
        step("the account asks for the step-up")
        d.find_element(By.NAME, "password").send_keys(password)
        d.find_element(By.NAME, "code").send_keys(totp())
        d.find_element(By.CSS_SELECTOR, "form[action$='/account/step-up'] button[type='submit']").click()
        text_present("Step-up done")
    d.find_element(By.ID, "passkey-name").send_keys("vm key")
    d.find_element(By.CSS_SELECTOR, "[data-passkey='register']").click()
    WebDriverWait(d, 30).until(lambda drv: "vm key" in drv.find_element(By.TAG_NAME, "table").text)
    assert len(d.get_credentials()) == 1, d.get_credentials()

    step("log out (CLI), then log in with the passkey alone")
    subprocess.run(["su", "-", "alice", "-c", "magrathea logout"], check=True)
    d.get(base + "login?next=/device")
    d.find_element(By.CSS_SELECTOR, "[data-passkey='login']").click()
    until(ec.url_matches(r"/s/[^/?]+/device$"))
    text_present("session until")
    who = subprocess.run(["su", "-", "alice", "-c", "magrathea whoami"], capture_output=True, text=True, check=True).stdout
    assert "Session:" in who, who

    step("magrathea login -webauthn: the link, the passkey, the session file")
    subprocess.run(["su", "-", "alice", "-c", "magrathea logout"], check=True)
    cli = subprocess.Popen(["su", "-", "alice", "-c", "magrathea login -webauthn -no-browser"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
    line = cli.stdout.readline()
    assert "http://localhost:" in line, line
    d.get(line.split(": ", 1)[1].strip())
    until(ec.url_contains("/login?next=/done"))
    click("[data-passkey='login']")
    until(ec.url_contains("/done"))
    text_present("Logged in")
    out, _ = cli.communicate(timeout=30)
    assert cli.returncode == 0 and "Logged in." in out, (cli.returncode, out)
    who = subprocess.run(["su", "-", "alice", "-c", "magrathea whoami"], capture_output=True, text=True, check=True).stdout
    assert "Session:" in who, who

    step("F41: a second browser with the used link: a theft, the GUI stops")
    # A page without the updates stays open in the first browser (S-110, S-113: each page checks the key).
    d.get(base + "account")  # the page Account, or the login page without a session: no updates on both
    WebDriverWait(d, 30).until(lambda drv: drv.find_elements(By.CSS_SELECTOR, "form") and
                               not drv.find_elements(By.CSS_SELECTOR, "main[data-refresh]"))
    # S-112: another user who asks the port without the cookie does not get the key of this start.
    try:
        urllib.request.urlopen(url.split("/s/")[0] + "/", timeout=5)
        raise AssertionError("an answer outside the base")
    except urllib.error.HTTPError as err:
        assert err.code == 404 and err.headers.get("X-Magrathea-Instance") is None, (err.code, dict(err.headers))

    d2 = browser()
    d2.get(url)
    WebDriverWait(d2, 30).until(lambda drv: "used before" in drv.find_element(By.TAG_NAME, "body").text)
    d2.quit()

    step("S-110: another program on the port of the stopped GUI does not get into the open page")
    port = int(url.split("/")[2].split(":")[1])

    class Foreign(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<p id=foreign>foreign login form</p>")

        def log_message(self, *args):
            pass

    class Foreign6(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

    servers = []
    for cls, host in ((http.server.ThreadingHTTPServer, "127.0.0.1"), (Foreign6, "::1")):
        for _ in range(60):  # the GUI closes its listeners
            try:
                servers.append(cls((host, port), Foreign))
                break
            except OSError:
                time.sleep(0.5)
        else:
            raise AssertionError(f"the port {port} on {host} is not free")
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    WebDriverWait(d, 30).until(lambda drv: "The GUI stopped" in drv.find_element(By.TAG_NAME, "body").text)
    assert not d.find_elements(By.ID, "foreign"), d.find_element(By.TAG_NAME, "body").text
    # S-113: the forms of the page do not send (a password does not go to the other program): the buttons are
    # disabled; the fields are read-only (GUI-10: the user can copy the input) or disabled.
    enabled = [el for el in d.find_elements(By.CSS_SELECTOR, "form button, form input")
               if el.is_enabled() and el.get_attribute("readonly") is None]
    assert not enabled, [el.get_attribute("outerHTML") for el in enabled]
    time.sleep(12)  # two more intervals of the updates: they stopped
    assert not d.find_elements(By.ID, "foreign"), d.find_element(By.TAG_NAME, "body").text
    for srv in servers:
        srv.shutdown()
        srv.server_close()

    step("done")
finally:
    d.quit()
