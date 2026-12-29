"""The test of the examples of doc/admin/service-identity-library.md (plan 66 step g): the C example and the Python
example as they are in the page, with the headers of magrathea-serviceid testheader.

Usage: python3 examples_test.py <page> <directory of the library> <directory of testheader>
"""

import json
import os
import socket
import struct
import subprocess
import sys
import time

page, libdir, th = sys.argv[1:4]
env = dict(os.environ, LD_LIBRARY_PATH=os.path.join(libdir, "lib"))
with open(os.path.join(th, "cases.json")) as f:
    index = json.load(f)


def example(name):
    """The code block after the line <!-- example: name --> of the page."""
    lines = open(page).read().split("\n")
    start = lines.index(f"<!-- example: {name} -->")
    assert lines[start + 1].startswith("```"), lines[start + 1]
    end = lines.index("```", start + 2)
    with open(name, "w") as f:
        f.write("\n".join(lines[start + 2:end]) + "\n")
    return name


def header(name):
    case = next(c for c in index["cases"] if c["name"] == name)
    with open(os.path.join(th, case["file"]), "rb") as f:
        return f.read()


def wait(connect):
    for _ in range(100):
        try:
            return connect()
        except OSError:
            time.sleep(0.1)
    raise AssertionError("the server does not answer")


def call(connect, data):
    """Sends data, returns the answer of the server (b"" when it closes the connection)."""
    s = wait(connect)
    s.settimeout(15)
    s.sendall(data)
    out = b""
    while chunk := s.recv(4096):
        out += chunk
    s.close()
    return out


def tcp(port):
    return lambda: socket.create_connection(("127.0.0.1", port), timeout=2)


def unix(path):
    def connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        return s
    return connect


def v1_header(network, service):
    """The header of a unix socket (the version 1), as the sidecar writes it."""
    value = json.dumps({"v": 1, "network": network, "service": service, "kind": "device", "device": "laptop",
                        "login": "anna", "groups": ["dev"]}, separators=(",", ":")).encode()
    addrs = bytes([10, 87, 0, 5, 10, 87, 4, 20]) + struct.pack(">HH", 51000, 443)
    body = addrs + bytes([0xE0]) + struct.pack(">H", len(value)) + value
    return b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x11]) + struct.pack(">H", len(body)) + body


net, svc, chain = index["network"], index["service"], os.path.join(th, index["chain"])
valid, unsigned = header("valid"), header("no TLV 0xE1")
procs = []
try:
    # The C example in the mode TCP; the loopback is a permitted prefix (the signed source is another address).
    src = example("serviceid-server.c")
    subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-o", "serviceid-server",
                    src, "-I", os.path.join(libdir, "include"), "-L", os.path.join(libdir, "lib"),
                    "-lmagrathea-serviceid", "-lpthread"], check=True)
    procs.append(subprocess.Popen(["./serviceid-server", "-test", "18443", net, svc, chain, "127.0.0.0/8"], env=env))
    out = call(tcp(18443), valid)
    print("C example:", out)
    assert out == b"hello anna on laptop\n", out
    assert call(tcp(18443), valid) == b"", "the C example accepted a replay"
    assert call(tcp(18443), unsigned) == b"", "the C example accepted a header without a signature"

    # The Python example in the mode TCP and in the mode UNIX (behind the sidecar: the sender is this uid).
    py = example("serviceid_server.py")
    procs.append(subprocess.Popen([sys.executable, "-I", py, "--network", net, "--service", svc, "--chain", chain,
                                   "--port", "18444", "--prefix", "127.0.0.0/8", "--test"], env=env))
    out = call(tcp(18444), valid)
    print("Python example (TCP):", out)
    assert out == b"hello anna on laptop\n", out
    assert call(tcp(18444), valid) == b"", "the Python example accepted a replay"
    # S-539: the mode UNIX needs --sender-uid (the header of the version 1 has no signature).
    r = subprocess.run([sys.executable, "-I", py, "--network", net, "--service", "web", "--unix",
                        os.path.abspath("x.sock")], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "--sender-uid" in r.stderr, (r.returncode, r.stderr)
    # As in the Deployment of the page: the folder with the mode 0750 and the group of the sidecar, the socket in it
    # with the mode 0666 (the umask of the backend does not stop the sidecar, which has another uid).
    folder = os.path.abspath("app")
    sock = os.path.join(folder, "magrathea.sock")
    procs.append(subprocess.Popen([sys.executable, "-I", py, "--network", net, "--service", "web", "--unix", sock,
                                   "--sender-uid", str(os.getuid()), "--socket-group", str(os.getgid())], env=env,
                                  preexec_fn=lambda: os.umask(0o077)))
    out = call(unix(sock), v1_header(net, "web"))
    st_dir, st_sock = os.stat(folder), os.stat(sock)
    assert st_dir.st_mode & 0o777 == 0o750 and st_dir.st_gid == os.getgid(), oct(st_dir.st_mode)
    assert st_sock.st_mode & 0o777 == 0o666, oct(st_sock.st_mode)
    print("Python example (UNIX):", out)
    assert out == b"hello anna on laptop\n", out
    assert call(unix(sock), v1_header(net, "other")) == b"", "the Python example accepted another service"
    assert call(unix(sock), valid) == b"", "the Python example accepted a signed header on a unix socket"
    print("examples_test.py: all checks passed")
finally:
    for p in procs:
        p.kill()
        p.wait()
