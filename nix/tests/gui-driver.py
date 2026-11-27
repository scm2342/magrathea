# The browser of the VM test gui (plans/29): headless Chromium through Selenium, against `magrathea gui`.
# Usage: gui-driver <url of magrathea gui> <password> <totp code> <file for the join text>
# It prints each step; an exception (with the page source) fails the test.
import os
import sys
import time

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec
from selenium.webdriver.support.ui import WebDriverWait

url, password, code, join_out = sys.argv[1:5]


def browser():
    o = webdriver.ChromeOptions()
    o.binary_location = os.environ["CHROMIUM"]
    for a in ("--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"):
        o.add_argument(a)
    return webdriver.Chrome(service=Service(os.environ["CHROMEDRIVER"]), options=o)


def step(text):
    print(f"gui-driver: {text}", flush=True)


d = browser()
wait = WebDriverWait(d, 30)


def text_present(t):
    try:
        wait.until(lambda drv: t in drv.find_element(By.TAG_NAME, "body").text)
    except Exception:
        print(d.page_source)
        raise


try:
    step("start: the secret of the link becomes the cookie")
    d.get(url)
    wait.until(ec.url_matches(r"/device$"))
    assert "#" not in d.current_url, d.current_url
    text_present("This device")
    text_present("laptop")
    text_present("Log in")
    # HttpOnly: invisible to the scripts of the page, but WebDriver sees it.
    c = d.get_cookie("magrathea_gui")
    assert c and c["httpOnly"] and c["sameSite"] == "Strict", c

    step("the page loads only the script and the style of the GUI")
    scripts = [s.get_attribute("src") for s in d.find_elements(By.TAG_NAME, "script")]
    assert len(scripts) == 1 and scripts[0].endswith("/static/gui.js"), scripts

    step("add a device without a session: the login first")
    d.find_element(By.CSS_SELECTOR, "form[action='/add-device'] button").click()
    wait.until(ec.url_contains("/login"))
    d.find_element(By.NAME, "password").send_keys(password)
    d.find_element(By.NAME, "code").send_keys(code)
    d.find_element(By.CSS_SELECTOR, "form[action='/login'] button").click()
    wait.until(ec.url_matches(r"/device$"))
    text_present("session until")

    step("add a device: the review, then the QR code and the join text")
    d.find_element(By.CSS_SELECTOR, "form[action='/add-device'] button").click()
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

    step("a second browser: the used link does not operate")
    d2 = browser()
    d2.get(url)
    WebDriverWait(d2, 30).until(lambda drv: "not valid" in drv.find_element(By.TAG_NAME, "body").text)
    d2.get(url.split("#")[0] + "device")
    assert "not authorized" in d2.find_element(By.TAG_NAME, "body").text, d2.page_source
    d2.quit()

    step("done")
finally:
    d.quit()
