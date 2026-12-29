# An instance of a workload class for the VM test embed (plan 73 step f): the library libmagrathea-embed through
# ctypes. Arguments: <library> <join file> <key directory> <status file>. Environment: INSTANCE (the instance name),
# LEAVE=1 (leave the network at SIGTERM). The instance listens on the port 443 of the overlay. Each connection gets
# "hello <login> <kind>", then an echo of each line ("echo <line>") until the end of the data of the caller. The
# status JSON goes into the status file every half second; the log of the library goes to the standard error.
import ctypes
import json
import os
import signal
import socket
import sys
import threading
import time

lib_path, join_file, state_dir, status_file = sys.argv[1:5]
lib = ctypes.CDLL(lib_path)
P = ctypes.c_void_p
LOG = ctypes.CFUNCTYPE(None, P, ctypes.c_int, ctypes.c_char_p)
lib.magrathea_embed_config_new.restype = P
lib.magrathea_embed_config_free.argtypes = [P]
for f in ("join", "state_dir", "instance"):
    getattr(lib, "magrathea_embed_config_set_" + f).argtypes = [P, ctypes.c_char_p]
lib.magrathea_embed_config_set_log.argtypes = [P, LOG, P]
lib.magrathea_embed_start.argtypes = [P, ctypes.POINTER(P), ctypes.POINTER(P)]
lib.magrathea_embed_status.argtypes = [P]
lib.magrathea_embed_status.restype = P
lib.magrathea_embed_listen.argtypes = [P, ctypes.c_uint16, ctypes.POINTER(P), ctypes.POINTER(P)]
lib.magrathea_listener_accept.argtypes = [P, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(P)]
lib.magrathea_listener_close.argtypes = [P]
lib.magrathea_embed_leave.argtypes = [P, ctypes.c_int, ctypes.POINTER(P)]
lib.magrathea_embed_stop.argtypes = [P]
lib.magrathea_embed_free.argtypes = [P]
lib.magrathea_embed_strerror.restype = ctypes.c_char_p

TIMEOUT = -6


def text(p):
    s = ctypes.string_at(p.value).decode() if p.value else ""
    if p.value:
        lib.magrathea_embed_free(p)
    return s


@LOG
def log(_ctx, level, line):
    print(f"library [{level}] {line.decode()}", file=sys.stderr, flush=True)


c = lib.magrathea_embed_config_new()
lib.magrathea_embed_config_set_join(c, open(join_file, "rb").read().strip())
lib.magrathea_embed_config_set_state_dir(c, state_dir.encode())
if os.environ.get("INSTANCE"):
    lib.magrathea_embed_config_set_instance(c, os.environ["INSTANCE"].encode())
lib.magrathea_embed_config_set_log(c, log, None)
e, err = P(), P()
rc = lib.magrathea_embed_start(c, ctypes.byref(e), ctypes.byref(err))
lib.magrathea_embed_config_free(c)
if rc != 0:
    raise SystemExit(f"start: {lib.magrathea_embed_strerror(rc).decode()}: {text(err)}")
listener = P()
if lib.magrathea_embed_listen(e, 443, ctypes.byref(listener), None) != 0:
    raise SystemExit("listen failed")

stop = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: stop.set())


def report():
    while not stop.is_set():
        s = text(P(lib.magrathea_embed_status(e)))
        with open(status_file + ".new", "w") as f:
            f.write(s + "\n")
        os.replace(status_file + ".new", status_file)
        time.sleep(0.5)


def serve(fd, caller):
    with socket.socket(fileno=fd) as conn:
        conn.sendall(f"hello {caller.get('login', '-')} {caller.get('kind', '-')}\n".encode())
        buf = b""
        while True:
            try:
                data = conn.recv(4096)
            except OSError as ex:
                print(f"connection: {ex}", file=sys.stderr, flush=True)
                return
            if not data:
                print("connection: the end of the data of the caller", file=sys.stderr, flush=True)
                return
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                conn.sendall(b"echo " + line + b"\n")


threading.Thread(target=report, daemon=True).start()
while not stop.is_set():
    fd, identity = ctypes.c_int(), P()
    rc = lib.magrathea_listener_accept(listener, 500, ctypes.byref(fd), ctypes.byref(identity))
    if rc == TIMEOUT:
        continue
    if rc != 0:
        print(f"accept: {lib.magrathea_embed_strerror(rc).decode()}", file=sys.stderr, flush=True)
        break
    caller = json.loads(text(identity))
    print(f"caller: {json.dumps(caller)}", file=sys.stderr, flush=True)
    threading.Thread(target=serve, args=(fd.value, caller), daemon=True).start()
lib.magrathea_listener_close(listener)
if os.environ.get("LEAVE") == "1":
    err = P()
    rc = lib.magrathea_embed_leave(e, 30000, ctypes.byref(err))
    print(f"leave: {rc} {text(err)}", file=sys.stderr, flush=True)
lib.magrathea_embed_stop(e)
