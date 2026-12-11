"""The log filter of the devshell commands check and check-remote.

Input (stdin): the output of nix with --log-format internal-json. Output: the readable log (as -L) on stdout and in
the log file, and a short status file that is new after each change: the running builds, the finished ones, the
failed ones. The command check-status shows the status file.
"""

import json
import os
import re
import sys
import time

log_path, status_path = sys.argv[1], sys.argv[2]
start = time.time()
names = {}  # activity id -> build name
running = {}  # activity id -> start time
finished = []  # (name, seconds)
failed = []
builds_id = None  # the activity of all builds (type 104): its progress has the total
progress = None  # [done, expected, running, failed] of nix
# Nix sends the stop of a build late: when the builds that need its output are done. A build without a stop is not
# always running: the count of the running builds is the one of nix, and the list has only that many, the last ones.
last_write = 0.0


def short(drv):
    base = os.path.basename(drv)
    base = re.sub(r"^[0-9a-z]{32}-", "", base)
    return re.sub(r"\.drv$", "", base)


def fmt(seconds):
    m, s = divmod(int(seconds), 60)
    return f"{m}m{s:02d}s"


def write_status(final=None):
    now = time.time()
    active = sorted(running.items(), key=lambda kv: kv[1])
    if progress and len(progress) > 2 and final is None:
        active = active[len(active) - min(len(active), progress[2]):]
    elif final is not None:
        active = []
    lines = [
        f"check: {final or 'running'}, {fmt(now - start)} since the start ({time.strftime('%H:%M:%S')})",
        f"builds: {len(active)} running, {len(finished)} finished, {len(failed)} failed"
        + (f" (nix: {progress[0]} done of about {progress[1]})" if progress else ""),
        f"log: {log_path}",
    ]
    if failed:
        lines.append("")
        lines.append("failed:")
        lines += [f"  {n}" for n in failed]
    if active:
        lines.append("")
        lines.append("running:")
        for i, t in active:
            lines.append(f"  {fmt(now - t):>8}  {names.get(i, '?')}")
    if finished:
        lines.append("")
        lines.append("last finished:")
        lines += [f"  {fmt(s):>8}  {n}" for n, s in finished[-10:]]
    tmp = status_path + ".tmp"
    with open(tmp, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, status_path)


def emit(text, out):
    print(text, flush=True)
    out.write(text + "\n")


with open(log_path, "w") as out:
    write_status()
    for raw in sys.stdin:
        raw = raw.rstrip("\n")
        if not raw.startswith("@nix "):
            emit(raw, out)
            continue
        try:
            ev = json.loads(raw[5:])
        except ValueError:
            emit(raw, out)
            continue
        action = ev.get("action")
        changed = False
        if action == "start" and ev.get("type") == 104:
            builds_id = ev.get("id")
        elif action == "result" and ev.get("type") == 105 and ev.get("id") == builds_id:
            new = (ev.get("fields") or [0, 0])[:4]
            changed, progress = new != progress, new
        if action == "start" and ev.get("type") == 105:  # a build
            fields = ev.get("fields") or [""]
            names[ev["id"]] = short(fields[0]) if fields[0] else ev.get("text", "?")
            running[ev["id"]] = time.time()
            emit(ev.get("text", ""), out)
            changed = True
        elif action == "stop" and ev.get("id") in running:
            t = running.pop(ev["id"])
            finished.append((names.get(ev["id"], "?"), time.time() - t))
            changed = True
        elif action == "result" and ev.get("type") == 101:  # a line of a build log
            fields = ev.get("fields") or [""]
            emit(f"{names.get(ev.get('id'), '?')}> {fields[0]}", out)
        elif action == "msg":
            text = ev.get("msg", "")
            emit(text, out)
            plain = re.sub(r"\x1b\[[0-9;]*m", "", text)
            for m in re.finditer(r"(?:Cannot build|builder for) '([^']+\.drv)'", plain):
                n = short(m.group(1))
                if n not in failed:
                    failed.append(n)
                    changed = True
        if changed or time.time() - last_write > 10:
            write_status()
            last_write = time.time()
    write_status(final="ended" + (", with failed builds" if failed else ""))
