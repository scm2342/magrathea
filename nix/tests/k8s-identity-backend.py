# The backend behind the sidecar in the VM test k8s-services (plan 66 §6): the container "gitlab" of the Deployment of
# doc/admin/kubernetes-caller-identity.md. As the Go example of that page, it makes the folder /run/magrathea/app
# (the mode 0750, the group 10001 of the sidecar) and its socket in it, admits only the uid 10001 (SO_PEERCRED),
# reads the PROXY header of the version 1 that the sidecar writes, and answers with the TLV 0xE0 and the source
# address of the header. Each line on stdout (kubectl logs) is one event:
#   identity <JSON of 0xE0> src <the source address of the header>
#   hold <JSON>, closed <JSON>    (the path /hold: the connection stays open until the sidecar closes it)
#   refused uid <uid>, error <text>
import json
import os
import socket
import struct
import sys
import threading

SIG = b"\r\n\r\n\x00\r\nQUIT\n"
DIR = "/run/magrathea/app"
SIDECAR_UID = 10001


def log(line):
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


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
    fam = h[13]
    if fam == 0x11:
        src = "%s:%d" % (socket.inet_ntop(socket.AF_INET, rest[0:4]), struct.unpack("!H", rest[8:10])[0])
        tlvs = rest[12:]
    elif fam == 0x21:
        src = "[%s]:%d" % (socket.inet_ntop(socket.AF_INET6, rest[0:16]), struct.unpack("!H", rest[32:34])[0])
        tlvs = rest[36:]
    else:
        raise ValueError("the family %#x" % fam)
    found = []
    while tlvs:
        t, n = tlvs[0], struct.unpack("!H", tlvs[1:3])[0]
        if t == 0xE0:
            found.append(json.loads(tlvs[3:3 + n].decode("utf-8")))
        elif t == 0xE1:
            raise ValueError("a TLV 0xE1 behind the sidecar")
        tlvs = tlvs[3 + n:]
    if len(found) != 1 or found[0].get("v") != 1:
        raise ValueError("not one TLV 0xE0 of the version 1: %r" % found)
    return json.dumps(found[0], sort_keys=True, separators=(",", ":")), src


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


def handle(c):
    try:
        _, peer, _ = struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer != SIDECAR_UID:
            log("refused uid %d" % peer)
            return
        body, src = header(c)
        log("identity %s src %s" % (body, src))
        answer(c, body + " src " + src)
    except Exception as e:  # noqa: BLE001 - the log is the output of the test
        log("error %r" % e)
    finally:
        c.close()


def main():
    try:
        os.mkdir(DIR, 0o750)
    except FileExistsError:
        pass
    os.chown(DIR, -1, SIDECAR_UID)
    os.chmod(DIR, 0o750)
    path = DIR + "/magrathea.sock"
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    os.chmod(path, 0o666)  # as serviceid.Listen: the folder (0750, the group of the sidecar) and the uid check
    s.listen(64)
    log("listening on %s as uid %d" % (path, os.getuid()))
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


main()
