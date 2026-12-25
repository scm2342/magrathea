// magrathea gui (plans/29, ADR-0041): the only script of the GUI. No inline scripts (Content Security Policy).
"use strict";

// The path of the pages (/s/<random>/, F40 of the security review): the cookie of the GUI is only for this path.
const base = document.documentElement.dataset.base || "/";

// The start: change the single-use secret of the URL fragment into the cookie (plans/13). The browser does not
// send the fragment to the server; the secret leaves the address bar at once.
async function start(el) {
  // The fragment: the secret, and after "|" the page after the start (release 0.29: a link of the tray).
  const [secret, page] = location.hash.slice(1).split("|");
  history.replaceState(null, "", base);
  if (!secret) {
    el.textContent = "Open the link that magrathea gui printed (it is valid once and for 60 seconds).";
    return;
  }
  const r = await fetch(base + "auth", {
    method: "POST",
    headers: {"Content-Type": "application/x-www-form-urlencoded"},
    body: new URLSearchParams({secret}),
    credentials: "same-origin",
  });
  if (r.ok) {
    // The start page (the dashboard or "This device"), or the page of the link when it is a plain name.
    location.replace(base + (page && /^[a-z][a-z/-]{0,40}$/.test(page) ? page : "start"));
    return;
  }
  el.textContent = await r.text();
  el.className = "error";
}

// The updates: every few seconds, the main part of the page again (as the TUI), but not while the user works on the
// page (busy). An update must have the key of this start of the GUI (S-110): after a stop, another program can
// listen on the port; its answers do not have the key, and the page stops the updates. The notice, the error or the
// warning of the first load (flash) stays after each update, until the user leaves the page.
function refresh(main, flash) {
  const seconds = Number(main.dataset.refresh);
  const key = document.documentElement.dataset.instance;
  markServerOpen(main);
  // Plan 67 B3 (GUI-02, the target R4): one update at a time, at most 25 s for each; after a failure the next update
  // waits two times longer, up to 60 s. The updates do not pile up when a server node does not answer.
  let delay = seconds * 1000;
  let stop = false;
  // Plan 67 B5: the server sends the main part again only when it changed (ETag); else the page stays as it is.
  let etag = "";
  const state = updateState();
  let lastGood = new Date();
  let failedSince = null;
  state.say("Updated " + clock(lastGood));
  // The target R6: a page that nobody used for a minute updates only after data-idle-refresh seconds (at most 2
  // calls of the server nodes in a minute), and a hidden page does not update. A use of the page, or the page again
  // in front, updates it at once when its data is older than its interval.
  const idleSeconds = Math.max(Number(main.dataset.idleRefresh) || seconds, seconds);
  let lastUse = Date.now();
  let lastTry = Date.now();
  let timer = null;
  let running = false;
  const idle = () => Date.now() - lastUse > 60000;
  const interval = () => (idle() ? idleSeconds : seconds) * 1000;
  const schedule = (ms) => {
    clearTimeout(timer);
    timer = stop || document.hidden ? null : setTimeout(tick, ms);
  };
  const soon = () => {
    if (!running) schedule(Math.max(0, seconds * 1000 - (Date.now() - lastTry)));
  };
  for (const ev of ["pointermove", "pointerdown", "keydown", "wheel", "touchstart", "input"]) {
    document.addEventListener(ev, () => {
      const was = idle();
      lastUse = Date.now();
      if (was) soon();
    }, {capture: true, passive: true});
  }
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) schedule(0); // schedule stops the timer of a hidden page
    else soon();
  });
  const tick = async () => {
    timer = null;
    if (stop || document.hidden) return;
    running = true;
    lastTry = Date.now();
    let ok = true;
    const why = busy(main);
    if (why) {
      state.say(why === "panel" ? "Updates paused while a panel is open" : "Updates paused while you work on the page");
    } else {
      ok = await update();
      if (stop) return;
      if (ok) {
        lastGood = new Date();
        failedSince = null;
        state.say("Updated " + clock(lastGood));
      } else {
        failedSince = failedSince || new Date();
        state.say("No answer since " + clock(failedSince) + "; the page shows the data of " + clock(lastGood), true);
      }
    }
    running = false;
    // After a failure the interval doubles up to 60 s (R4), but an idle page waits at least its idle interval.
    delay = ok ? interval() : Math.max(interval(), Math.min(delay * 2, 60000));
    schedule(delay);
  };
  const update = async () => {
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 25000);
    let r;
    try {
      const headers = {"X-Magrathea-Part": "main"};
      if (etag) headers["If-None-Match"] = etag;
      r = await fetch(location.pathname + location.search, {headers, credentials: "same-origin", signal: abort.signal});
    } catch (e) {
      return false; // the GUI stopped, the network of the browser, or no answer in time: the next try later
    } finally {
      clearTimeout(timer);
    }
    if (!key || r.headers.get("X-Magrathea-Instance") !== key) {
      stop = true;
      stopped(main);
      return false;
    }
    if (r.status === 304) return true;
    if (r.ok && r.headers.get("Content-Type")?.startsWith("text/html") && !busy(main)) {
      // The answer is the header and the main part (GUI-13): the badge and the session in the header stay true.
      const t = document.createElement("template");
      t.innerHTML = await r.text();
      // GUI-21: an alert that the page shows already (a load error that stays) is not an alert again: a screen
      // reader reads it one time, not at each update. A new or changed alert keeps its role.
      const alerts = new Set([...main.querySelectorAll("[role=alert], .error")].map((e) => e.textContent.trim()));
      for (const e of t.content.querySelectorAll("[role=alert]")) {
        if (alerts.has(e.textContent.trim())) e.removeAttribute("role");
      }
      const head = t.content.querySelector("header.head");
      if (head) {
        head.remove();
        document.querySelector("header.head")?.replaceWith(head);
        state.attach();
      }
      main.replaceChildren(t.content);
      etag = r.headers.get("ETag") || "";
      const shown = [...main.querySelectorAll(".notice, .error, .warn-box")].map((e) => e.textContent);
      for (const c of flash) {
        if (shown.includes(c.textContent)) continue;
        const h1 = main.querySelector("h1");
        if (h1) h1.before(c.cloneNode(true));
        else main.prepend(c.cloneNode(true));
      }
      markServerOpen(main);
      labelCells(main);
    }
    return r.ok;
  };
  schedule(delay);
}

// clock is the local time of day (hh:mm:ss).
function clock(d) {
  return d.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false});
}

// updateState is the small status line of the updates in the header (GUI-13): "Updated 12:04:05", "Updates paused
// …", "No answer since …". It is not a live region: a screen reader does not read it at each update.
function updateState() {
  const el = document.createElement("span");
  el.className = "update-state";
  const attach = () => document.querySelector("header.head")?.append(el);
  attach();
  return {
    attach,
    say(text, bad) {
      el.textContent = text;
      el.classList.toggle("bad", !!bad);
    },
  };
}

// markServerOpen marks the panels (details) that the page opened itself: a panel that the user opened stops the
// updates.
function markServerOpen(main) {
  for (const d of main.querySelectorAll("details[open]")) d.dataset.serverOpen = "1";
}

// busy: the user works on the page, and an update would take away the input, the error or the panel (rule: keep the
// input after an error; do not hide errors). The focus in a control of the page; a refused form with its error
// next to it; a panel that the user opened (in Safari a click on a summary does not move the focus); a selected text
// (for example a device ID to copy).
// The answer is the reason ("panel", "work") or "" (GUI-13: the status line names it).
function busy(main) {
  if (main.querySelector("details[open]:not([data-server-open])")) return "panel";
  const a = document.activeElement;
  if (main.contains(a) && a !== main) return "work";
  if (main.querySelector(".near-form")) return "work";
  const sel = window.getSelection();
  return sel && !sel.isCollapsed && main.contains(sel.anchorNode) ? "work" : "";
}

// flashOfFirstLoad: copies of the notice, the error and the warning that the address of the first load gave
// (?notice=, ?info=, ?error=, ?warn=); without the role, so that a screen reader does not read them again after each
// update.
const flashParams = ["notice", "info", "error", "warn", "cmd"];
function flashOfFirstLoad(main) {
  if (!flashParams.some((k) => new URLSearchParams(location.search).has(k))) return [];
  const sel = ":scope > .notice, :scope > .info, :scope > .error[role=alert], :scope > .warn-box";
  return [...main.querySelectorAll(sel)].map((e) => {
    const c = e.cloneNode(true);
    for (const x of [c, ...c.querySelectorAll("[role]")]) x.removeAttribute("role");
    return c;
  });
}

// stopped tells the user that this GUI stopped (S-110): the page does not use the answers of the port again, and its
// forms do not send (S-113: a password does not go to another program on the port). The fields are read-only, not
// disabled (GUI-10): the user can still copy a long input. The next step comes from the host (data-stopped: the
// command, the tray or the app).
let guiStopped = false;
function stopped(main) {
  if (guiStopped) return;
  guiStopped = true;
  document.querySelectorAll("form input, form textarea").forEach((el) => { el.readOnly = true; });
  document.querySelectorAll("form select, form button, form input[type=checkbox], form input[type=radio], " +
    "form input[type=file], form input[type=submit]").forEach((el) => { el.disabled = true; });
  const p = document.createElement("p");
  p.className = "error";
  p.setAttribute("role", "alert");
  const next = document.documentElement.dataset.stopped || "start magrathea gui again for a new link";
  p.textContent = "The GUI stopped. This page sends nothing now; copy your input if you need it, then " + next + ".";
  (main || document.body).prepend(p);
}

// A stopped GUI sends no form (S-113): also not with the Enter key in a read-only field.
document.addEventListener("submit", (e) => {
  if (guiStopped) {
    e.preventDefault();
    e.stopImmediatePropagation();
  }
}, true);

// typed: new input on the page since the last check (GUI-10). The check then counts as a use, so that a long edit
// does not end in the idle stop.
let typed = false;
document.addEventListener("input", () => { typed = true; }, true);

// alive asks the GUI of this start (S-113): a light request that does not count as a use (the idle stop), except
// after new input on the page (GUI-10). An answer without the key of this page, or no answer, is a stopped GUI.
async function alive() {
  const key = document.documentElement.dataset.instance;
  const input = typed;
  typed = false;
  try {
    const r = await fetch(base + "alive" + (input ? "?input=1" : ""), {credentials: "same-origin", cache: "no-store"});
    return !!key && r.headers.get("X-Magrathea-Instance") === key;
  } catch (e) {
    return false;
  }
}

// Each page checks the GUI each few seconds while it is visible (S-113: also the pages without the updates).
function watch() {
  const timer = setInterval(async () => {
    if (document.hidden || guiStopped) return;
    if (!await alive()) {
      clearInterval(timer);
      stopped(document.getElementById("main"));
    }
  }, 5000);
}

// Passkeys (plans/29): the buttons with data-passkey="login" | "register" | "step-up". The GUI server keeps the
// challenge of the node; the browser talks to the authenticator (a security key, a password manager).
const b64u = {
  enc(buf) {
    let s = "";
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(str) {
    const s = atob(str.replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(s, (c) => c.charCodeAt(0)).buffer;
  },
};

function creationOptions(o) {
  if (window.PublicKeyCredential?.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(o);
  o.challenge = b64u.dec(o.challenge);
  o.user.id = b64u.dec(o.user.id);
  for (const c of o.excludeCredentials || []) c.id = b64u.dec(c.id);
  return o;
}

function requestOptions(o) {
  if (window.PublicKeyCredential?.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(o);
  o.challenge = b64u.dec(o.challenge);
  for (const c of o.allowCredentials || []) c.id = b64u.dec(c.id);
  return o;
}

function credentialJSON(c) {
  if (c.toJSON) return c.toJSON();
  const r = c.response;
  const out = {id: c.id, rawId: b64u.enc(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults(),
    response: {clientDataJSON: b64u.enc(r.clientDataJSON)}};
  if (r.attestationObject) {
    out.response.attestationObject = b64u.enc(r.attestationObject);
    out.response.transports = r.getTransports ? r.getTransports() : [];
  } else {
    out.response.authenticatorData = b64u.enc(r.authenticatorData);
    out.response.signature = b64u.enc(r.signature);
    if (r.userHandle) out.response.userHandle = b64u.enc(r.userHandle);
  }
  return out;
}

async function postJSON(path, body) {
  const r = await fetch(path, {method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify(body), credentials: "same-origin"});
  const out = await r.json().catch(() => ({error: "the GUI did not answer"}));
  if (!r.ok) throw new Error(out.error || "error " + r.status);
  return out;
}

async function passkey(button) {
  const kind = button.dataset.passkey;
  const status = document.getElementById("passkey-status");
  const say = (text, error) => {
    if (status) {
      status.textContent = text;
      status.className = error ? "error" : "dim";
    }
  };
  if (!window.PublicKeyCredential) {
    say("This browser has no passkeys (WebAuthn).", true);
    return;
  }
  let name = "";
  if (kind === "register") {
    name = (document.getElementById("passkey-name")?.value || "").trim();
    if (!name) {
      say("Give the passkey a name first.", true);
      return;
    }
  }
  button.disabled = true;
  try {
    say("Waiting for the passkey (touch the key, or enter its PIN) …");
    const begin = await postJSON(base + "webauthn/begin", {kind, review: button.dataset.review || ""});
    const cred = kind === "register"
      ? await navigator.credentials.create({publicKey: creationOptions(begin.options)})
      : await navigator.credentials.get({publicKey: requestOptions(begin.options)});
    const done = await postJSON(base + "webauthn/finish", {id: begin.id, name, response: credentialJSON(cred),
      next: button.dataset.next || "/" + location.pathname.slice(base.length)});
    if (button.dataset.then === "apply") {
      // The step-up of a review: then apply it (the step-up is valid now; the password fields are not necessary).
      const form = button.closest("form");
      for (const i of form.querySelectorAll("[required]")) i.removeAttribute("required");
      form.requestSubmit(form.querySelector("button[value='apply']"));
      return;
    }
    location.assign(done.next);
  } catch (e) {
    say(e.name === "NotAllowedError" ? "Cancelled, or no passkey of this user on this authenticator." : e.message, true);
    button.disabled = false;
  }
}

document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-passkey]");
  if (b) {
    e.preventDefault();
    passkey(b);
  }
});

// The labels of the cells (the gallery review, finding 4): on a phone, a row of a list is a card; each cell shows the
// head of its column. The page updates (refresh) call it again.
function labelCells(root = document) {
  for (const t of root.querySelectorAll("table.list")) {
    const heads = [...t.querySelectorAll("thead th")].map((th) => th.querySelector(".sr") ? "" : th.textContent.trim());
    for (const tr of t.querySelectorAll("tbody > tr:not(.panel-row)")) {
      [...tr.cells].forEach((td, i) => { if (!td.hasAttribute("data-label")) td.dataset.label = heads[i] ?? ""; });
    }
  }
}

// The actions of a table row (the gallery review, finding 2): an open "Actions", "Details" or "Review" shows its
// panel in a row of the full width below the row, not in the narrow last column. Without the script, the panel
// stays in the column.
const panelRows = new WeakMap();
document.addEventListener("toggle", async (e) => {
  const d = e.target;
  if (!(d instanceof HTMLDetailsElement) || !d.parentElement?.matches("td.actions")) return;
  if (d.dataset.row) {
    rowInAddress(d);
    if (d.open && !d.querySelector(":scope > .panel") && !panelRows.has(d) && !(await loadPanel(d) && d.open)) return;
  }
  const tr = d.closest("tr");
  if (d.open) {
    const panel = d.querySelector(":scope > .panel");
    if (!panel || panelRows.has(d)) return;
    const row = document.createElement("tr");
    row.className = "panel-row";
    const td = document.createElement("td");
    td.colSpan = tr.cells.length;
    const wrap = tr.closest(".tablewrap");
    if (wrap) panel.style.maxWidth = Math.min(wrap.clientWidth - 32, 960) + "px";
    td.append(panel);
    row.append(td);
    tr.after(row);
    panelRows.set(d, {row, panel});
  } else if (panelRows.has(d)) {
    const {row, panel} = panelRows.get(d);
    d.append(panel);
    row.remove();
    panelRows.delete(d);
  }
}, true);

// rowInAddress puts the row with the open actions into the address (open=), and takes it out when the panel closes:
// a refused form of the row then comes back with its panel open, and the updates of the page keep it (plan 67 B5).
function rowInAddress(d) {
  const params = new URLSearchParams(location.search);
  if (d.open) params.set("open", d.dataset.row);
  else if (params.get("open") === d.dataset.row) params.delete("open");
  else return;
  const rest = params.toString();
  history.replaceState(null, "", location.pathname + (rest ? "?" + rest : "") + location.hash);
}

// loadPanel gets the actions of a row of a long list from the GUI (plan 67 B5: the list itself does not have them).
// Without the script, the link in the panel opens the list with the actions of the row.
async function loadPanel(d) {
  if (d.dataset.loading) return false;
  d.dataset.loading = "1";
  const link = d.querySelector(":scope > .row-link");
  const say = (text) => {
    if (!link) return;
    let p = link.querySelector(".load-state");
    if (!p) {
      p = document.createElement("span");
      p.className = "load-state";
      p.setAttribute("role", "status");
      link.prepend(p);
    }
    p.textContent = text;
  };
  say("Loading the actions … ");
  const params = new URLSearchParams(location.search);
  params.set("open", d.dataset.row);
  try {
    const r = await fetch(location.pathname + "?" + params, {headers: {"X-Magrathea-Part": "panel"},
      credentials: "same-origin"});
    const key = document.documentElement.dataset.instance;
    if (!key || r.headers.get("X-Magrathea-Instance") !== key) {
      stopped(document.getElementById("main"));
      return false;
    }
    const t = document.createElement("template");
    t.innerHTML = r.ok ? await r.text() : "";
    const panel = t.content.querySelector(".panel");
    if (!panel) {
      say(r.ok ? "The row is not in the list now. " : "The actions did not load (" + r.status + "). ");
      return false;
    }
    link?.remove();
    d.append(panel);
    return true;
  } catch (e) {
    say("The actions did not load. ");
    return false;
  } finally {
    delete d.dataset.loading;
  }
}

// A refused form (the gallery review, finding 6): the page shows the form again, open, scrolled to it, with its
// values (not the secrets) and the error next to it. sessionStorage is for this tab only and is read once.
const keep = "magrathea-form";
const secretName = /secret|password|code|token|key|recovery|request/i;

// A form post goes only to the GUI of this start (S-113): the check first, then the post.
document.addEventListener("submit", (e) => {
  const f = e.target;
  if (!(f instanceof HTMLFormElement) || f.method.toLowerCase() !== "post" || !document.documentElement.dataset.instance) return;
  if (f.dataset.alive === "1") {
    delete f.dataset.alive;
    return;
  }
  e.preventDefault();
  e.stopImmediatePropagation();
  if (f.dataset.pending) return; // GUI-09: a second click while the first one is sent
  f.dataset.pending = "1";
  const submitter = e.submitter;
  alive().then((ok) => {
    if (!ok) {
      delete f.dataset.pending;
      stopped(document.getElementById("main"));
      return;
    }
    f.dataset.alive = "1";
    f.requestSubmit(submitter && submitter.form === f ? submitter : undefined);
  });
}, true);

document.addEventListener("submit", (e) => {
  const f = e.target;
  if (!(f instanceof HTMLFormElement) || f.method.toLowerCase() !== "post") return;
  const values = [];
  [...f.elements].forEach((el, i) => {
    // data-keep: a field whose name looks like a secret, but its value is not one (the ID of a token).
    if (!el.name || /password|hidden|file|submit|button/.test(el.type) || (secretName.test(el.name) && !("keep" in el.dataset))) return;
    values.push([i, el.type === "checkbox" || el.type === "radio" ? el.checked : el.value]);
  });
  // GUI-07: the form is found again by its action (and its place among the forms with the same action), not by its
  // place on the page: a page with another filter has other forms before it.
  const action = f.getAttribute("action");
  const index = [...document.querySelectorAll("form")].filter((x) => x.getAttribute("action") === action).indexOf(f);
  sessionStorage.setItem(keep, JSON.stringify({page: location.pathname, index, action, values}));
  sending(f, e.submitter);
});

// sending (GUI-09, the target R2): a form that sends shows a progress text at once, and its buttons do not send it
// again. The buttons come back when the browser shows the page again (the back button), soon after a download (the
// page stays), and after 30 seconds (the server gives up on a change after 20 seconds).
function sending(f, submitter) {
  f.dataset.pending = "1";
  const note = document.createElement("span");
  note.className = "progress";
  note.setAttribute("role", "status");
  note.textContent = " Sending …";
  const button = submitter && submitter.form === f ? submitter : f.querySelector("button[type=submit], button:not([type])");
  if (button) button.after(note);
  else f.append(note);
  let buttons = [];
  // Later than the submit: the browser takes the value of the button first (a disabled button sends no value).
  setTimeout(() => {
    buttons = [...f.querySelectorAll("button, input[type=submit]")].filter((b) => !b.disabled);
    for (const b of buttons) b.disabled = true;
  }, 0);
  f.setAttribute("aria-busy", "true");
  const again = () => {
    clearTimeout(timer);
    for (const b of buttons) b.disabled = false;
    note.remove();
    f.removeAttribute("aria-busy");
    delete f.dataset.pending;
  };
  const timer = setTimeout(again, f.hasAttribute("data-download") ? 3000 : 30000);
  window.addEventListener("pageshow", again, {once: true});
}

function restoreForm() {
  const saved = sessionStorage.getItem(keep);
  sessionStorage.removeItem(keep);
  const err = document.querySelector(".error[role=alert]");
  if (!saved || !err || !location.search.includes("error=")) return;
  const s = JSON.parse(saved);
  const f = [...document.querySelectorAll("form")].filter((x) => x.getAttribute("action") === s.action)[s.index];
  if (s.page !== location.pathname || !f) return;
  for (const [i, v] of s.values) {
    const el = f.elements[i];
    if (!el) continue;
    if (typeof v === "boolean") el.checked = v;
    else el.value = v;
  }
  for (let d = f.closest("details"); d; d = d.parentElement?.closest("details")) d.open = true;
  // The error is in the flash at the top: a copy next to the form only when the form is far below it (else the page
  // shows the same error twice, one below the other).
  if (f.getBoundingClientRect().top - err.getBoundingClientRect().bottom < window.innerHeight / 2) return;
  const copy = err.cloneNode(true);
  copy.removeAttribute("role");
  copy.classList.add("near-form");
  f.before(copy);
  setTimeout(() => f.scrollIntoView({block: "center"}), 50); // after the panel row (toggle) moved the form
}

// openTarget opens the folded sections (details) around the element of an anchor (#approvals, a link of the
// contents or of "Needs attention"), so that the browser can show it.
function openTarget(id) {
  const t = id && document.getElementById(id);
  if (!t) return;
  for (let d = t.closest("details"); d; d = d.parentElement?.closest("details")) d.open = true;
}

document.addEventListener("click", (e) => {
  const a = e.target.closest?.('a[href^="#"]');
  if (a) openTarget(a.getAttribute("href").slice(1));
});
window.addEventListener("hashchange", () => openTarget(location.hash.slice(1)));

document.addEventListener("DOMContentLoaded", () => {
  const s = document.getElementById("start");
  if (s) {
    start(s);
    return;
  }
  labelCells();
  if (location.hash) {
    openTarget(location.hash.slice(1));
    document.getElementById(location.hash.slice(1))?.scrollIntoView();
  }
  restoreForm();
  document.querySelector('.side a[aria-current="page"]')?.scrollIntoView({block: "nearest", inline: "center"});
  const main = document.getElementById("main");
  const flash = main ? flashOfFirstLoad(main) : [];
  // A notice, an error or a warning comes once from the address: remove it from the address, so that a reload does
  // not show it again (the updates keep it on this page). The other parameters (the filter of a list) stay (GUI-07).
  const params = new URLSearchParams(location.search);
  if (flashParams.some((k) => params.has(k))) {
    flashParams.forEach((k) => params.delete(k));
    const rest = params.toString();
    history.replaceState(null, "", location.pathname + (rest ? "?" + rest : "") + location.hash);
  }
  if (main?.dataset.refresh) {
    refresh(main, flash);
  }
  watch();
});
