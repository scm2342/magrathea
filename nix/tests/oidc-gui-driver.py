# The browser of the VM test oidc: headless Chromium through Selenium, against `magrathea gui`, with the login of
# the IdP. The redirect of the IdP comes from another site: the browser applies SameSite to the cookie of the GUI.
# Usage: oidc-gui-driver <url of magrathea gui> <idp> <user> <password>
# It prints each step; an exception (with the page source) fails the test.
import os
import sys

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as ec
from selenium.webdriver.support.ui import WebDriverWait

url, idp, user, password = sys.argv[1:5]


def step(text):
    print(f"oidc-gui-driver: {text}", flush=True)


o = webdriver.ChromeOptions()
o.binary_location = os.environ["CHROMIUM"]
for a in ("--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"):
    o.add_argument(a)
d = webdriver.Chrome(service=Service(os.environ["CHROMEDRIVER"]), options=o)
d.command_executor._client_config.timeout = 600
d.set_page_load_timeout(600)
wait = WebDriverWait(d, 60)


def until(cond):
    try:
        wait.until(cond)
    except Exception:
        print(d.current_url)
        print(d.page_source)
        raise


try:
    step("start: the secret of the link becomes the cookie")
    d.get(url)
    until(ec.url_matches(r"/s/[^/?]+/device$"))
    base = d.current_url.rsplit("/", 1)[0] + "/"

    step("the login page has the button of the IdP")
    d.get(base + "login?next=/account")
    until(ec.element_to_be_clickable((By.LINK_TEXT, f"Log in with {idp}")))
    d.find_element(By.LINK_TEXT, f"Log in with {idp}").click()

    step("the login form of the IdP")
    until(ec.presence_of_element_located((By.ID, "username")))
    d.find_element(By.ID, "username").send_keys(user)
    d.find_element(By.ID, "password").send_keys(password)
    d.find_element(By.ID, "kc-login").click()

    step("back in the GUI: the page with the cookie, not the refusal")
    until(lambda drv: drv.current_url.startswith(base) and "/account" in drv.current_url)
    until(ec.presence_of_element_located((By.TAG_NAME, "body")))
    body = d.find_element(By.TAG_NAME, "body").text
    print(d.current_url)
    print(body)
    assert "not authorized" not in body, body
    assert "Logged in." in body, body
    step("done")
except Exception:
    print(d.current_url)
    print(d.page_source)
    raise
finally:
    d.quit()
