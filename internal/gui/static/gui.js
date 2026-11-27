// magrathea gui (plans/29, ADR-0041): the only script of the GUI. No inline scripts (Content Security Policy).
"use strict";

// The start: change the single-use secret of the URL fragment into the cookie (plans/13). The browser does not
// send the fragment to the server; the secret leaves the address bar at once.
async function start(el) {
  const secret = location.hash.slice(1);
  history.replaceState(null, "", "/");
  if (!secret) {
    el.textContent = "Open the link that magrathea gui printed (it is valid once and for 60 seconds).";
    return;
  }
  const r = await fetch("/auth", {
    method: "POST",
    headers: {"Content-Type": "application/x-www-form-urlencoded"},
    body: new URLSearchParams({secret}),
    credentials: "same-origin",
  });
  if (r.ok) {
    location.replace("/device");
    return;
  }
  el.textContent = await r.text();
  el.className = "error";
}

// The updates: every few seconds, the main part of the page again (as the TUI), but not while the user works in a
// form of the page.
function refresh(main) {
  const seconds = Number(main.dataset.refresh);
  setInterval(async () => {
    if (document.hidden || main.contains(document.activeElement) && document.activeElement !== document.body) {
      return;
    }
    try {
      const r = await fetch(location.pathname + location.search, {headers: {"X-Magrathea-Part": "main"}, credentials: "same-origin"});
      if (r.ok && r.headers.get("Content-Type")?.startsWith("text/html")) {
        main.innerHTML = await r.text();
      }
    } catch (e) {
      // The GUI stopped, or the network of the browser: the next try shows the data again.
    }
  }, seconds * 1000);
}

document.addEventListener("DOMContentLoaded", () => {
  const s = document.getElementById("start");
  if (s) {
    start(s);
    return;
  }
  // A notice is shown once: remove it from the address, so that a reload or an update does not show it again.
  if (location.search.includes("notice=")) {
    history.replaceState(null, "", location.pathname);
  }
  const main = document.getElementById("main");
  if (main?.dataset.refresh) {
    refresh(main);
  }
});
