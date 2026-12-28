# The local attacker of the VM test signed-identity (plan 71 §6a): a process without root on the host of the proxy. It
# listens on a backend port, takes the signed header of one connection of the proxy, closes the connection and the port,
# and sends the same header to a backend from the same source address and port.
#
#   signed-thief.py <listen port> <target port> [wait]
#
# wait: the target port is free now: write /tmp/thief.ready and wait until another process (the backend) listens on it.
# The last line of the output: "refused" (the backend closed the connection without data) or "ANSWER <the data>".
import os
import socket
import struct
import sys
import time

listen, target, wait = int(sys.argv[1]), int(sys.argv[2]), len(sys.argv) > 3
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", listen))
s.listen(1)
print("listens", flush=True)
while True:
    c, peer = s.accept()
    c.settimeout(10)
    head = b""
    while len(head) < 16:
        d = c.recv(16 - len(head))
        if not d:
            break
        head += d
    if len(head) < 16:
        c.close()
        continue
    n = struct.unpack("!H", head[14:16])[0]
    while len(head) < 16 + n:
        head += c.recv(16 + n - len(head))
    if b'"statement"' not in head:  # the proxy has no statement yet: only the addresses
        c.close()
        continue
    break
print("took a header of %d bytes from %s" % (len(head), peer), flush=True)
# A reset, not a FIN: no TIME_WAIT, so that the source port is free.
c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
c.close()
s.close()
if wait:
    open("/tmp/thief.ready", "w").close()
for _ in range(100):
    o = socket.socket()
    o.settimeout(5)
    o.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        o.bind(peer)
        o.connect(("127.0.0.1", target))
        break
    except OSError as e:
        print("not yet: %s" % e, flush=True)
        o.close()
        time.sleep(0.1)
else:
    sys.exit("no connection to the backend")
data = b""
try:
    o.sendall(head + b"GET / HTTP/1.0\r\n\r\n")
    while True:
        d = o.recv(4096)
        if not d:
            break
        data += d
except ConnectionError as e:
    print("the connection: %s" % e, flush=True)
print("ANSWER %r" % data if data else "refused", flush=True)
