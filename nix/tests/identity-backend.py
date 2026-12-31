# The backend of the VM test device-services for the identity of the caller (plan 64 §12): a reader of the format of
# doc/admin/service-identity-format.md in another language than Go. Each line of /run/idb/log is one event.
#
#   identity-backend.py good: /run/idb/magrathea.sock (it admits only the uid of magrathea-services, reads the PROXY
#                             header and answers with the JSON of the TLV 0xE0) and 127.0.0.1:8090 (TCP: it answers
#                             "tcp plain" or "tcp proxy", the first bytes)
#   identity-backend.py bad:  /run/idb/bad.sock, listened by the user nobody (not the recorded owner root)
#   identity-backend.py recipe: the recipe "a backend without code for the check" of doc/admin/service-identity.md:
#                             the socket of systemd (descriptor 3) in /run/myapp, no check of the uid; it runs as the
#                             user myapp and writes its events to stdout (the journal)
#
# The path /hold sends the answer and keeps the connection open until the proxy closes it ("closed <JSON>").
import json
import os
import pwd
import socket
import struct
import sys
import threading

SIG = b"\r\n\r\n\x00\r\nQUIT\n"
LOG = sys.stdout if sys.argv[1] == "recipe" else open("/run/idb/log", "a", buffering=1)


def log(line):
    LOG.write(line + "\n")


def recvn(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d:
            raise EOFError("short header")
        b += d
    return b


def header(c):
    h = recvn(c, 16)
    if h[:12] != SIG or h[12] != 0x21:
        raise ValueError("not a PROXY v2 header: %r" % h)
    rest = recvn(c, struct.unpack("!H", h[14:16])[0])
    tlvs = rest[{0x11: 12, 0x21: 36, 0x00: 0}[h[13]]:]
    found = []
    while tlvs:
        t, n = tlvs[0], struct.unpack("!H", tlvs[1:3])[0]
        if t == 0xE0:
            found.append(json.loads(tlvs[3:3 + n].decode("utf-8")))
        tlvs = tlvs[3 + n:]
    if len(found) != 1:
        raise ValueError("%d TLVs 0xE0" % len(found))
    return json.dumps(found[0], sort_keys=True, separators=(",", ":"))


def answer(c, body):
    req = b""
    while b"\r\n\r\n" not in req:
        d = c.recv(4096)
        if not d:
            return
        req += d
    c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body.encode() + b"\n")
    if req.startswith(b"GET /hold "):
        log("hold " + body)
        while c.recv(4096):
            pass
        log("closed " + body)


def handle(c, kind, uid):
    try:
        if kind == "recipe":  # no check of the peer: the directory and the group of the socket are the control
            body = header(c)
            log("recipe " + body)
        elif kind == "unix":
            _, peer, _ = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if peer != uid:
                log("refused uid %d" % peer)
                return
            body = header(c)
            log("identity " + body)
        else:
            first = c.recv(12, socket.MSG_PEEK)
            body = "tcp proxy" if first.startswith(SIG) else "tcp plain"
            log(body)
        answer(c, body)
    except Exception as e:  # noqa: BLE001 - the log is the output of the test
        log("error %r" % e)
    finally:
        c.close()


def serve(s, kind, uid):
    if kind != "recipe":  # a listen(2) on the socket of systemd makes the backend the listener (SO_PEERCRED)
        s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c, kind, uid), daemon=True).start()


def unix(path):
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    os.chmod(path, 0o666)  # each local user can connect: the uid check of the backend refuses them
    return s


svc = pwd.getpwnam("magrathea-services").pw_uid
if sys.argv[1] == "recipe":
    LOG.reconfigure(line_buffering=True)
    serve(socket.socket(fileno=3), "recipe", svc)
elif sys.argv[1] == "good":
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind(("127.0.0.1", 8090))
    threading.Thread(target=serve, args=(t, "tcp", svc), daemon=True).start()
    serve(unix("/run/idb/magrathea.sock"), "unix", svc)
else:
    s = unix("/run/idb/bad.sock")
    os.setgid(65534)
    os.setuid(65534)  # the listen of another user: SO_PEERCRED of the supervisor gives nobody
    serve(s, "unix", svc)
