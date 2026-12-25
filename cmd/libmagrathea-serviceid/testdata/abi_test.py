"""The Python test of libmagrathea-serviceid through ctypes (plan 66 §9, step g): the cases of magrathea-serviceid
testheader, the cut headers, threads, accept on a TCP connection, and the fork case.

Usage: python3 abi_test.py <path of libmagrathea-serviceid.so.0> <directory of testheader>
"""

import ctypes
import json
import os
import socket
import sys
import threading

NEED_MORE = 1
ERR_FORKED = -3
ERR_IO = -4

lib = ctypes.CDLL(sys.argv[1])
directory = sys.argv[2]

P = ctypes.c_void_p
lib.magrathea_serviceid_policy_new.restype = P
lib.magrathea_serviceid_policy_dup.restype = P
lib.magrathea_serviceid_policy_dup.argtypes = [P]
lib.magrathea_serviceid_policy_free.argtypes = [P]
for name in ("network", "service", "peer_address"):
    getattr(lib, f"magrathea_serviceid_policy_set_{name}").argtypes = [P, ctypes.c_char_p]
lib.magrathea_serviceid_policy_add_prefix.argtypes = [P, ctypes.c_char_p]
lib.magrathea_serviceid_policy_set_chain.argtypes = [P, ctypes.c_char_p, ctypes.c_size_t]
lib.magrathea_serviceid_policy_set_test_anchor.argtypes = [P, ctypes.c_int]
lib.magrathea_serviceid_policy_check.argtypes = [P]
lib.magrathea_serviceid_read.argtypes = [ctypes.c_char_p, ctypes.c_size_t, P, ctypes.POINTER(ctypes.c_size_t),
                                         ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(P)]
lib.magrathea_serviceid_accept.argtypes = [ctypes.c_int, P, ctypes.POINTER(P)]
lib.magrathea_serviceid_reason.restype = ctypes.c_char_p
lib.magrathea_serviceid_strerror.restype = ctypes.c_char_p
lib.magrathea_serviceid_identity_free.argtypes = [P]
for name in ("network", "service", "kind", "device", "node", "login", "source", "destination"):
    f = getattr(lib, f"magrathea_serviceid_identity_{name}")
    f.argtypes, f.restype = [P], ctypes.c_char_p
lib.magrathea_serviceid_identity_group_count.argtypes = [P]
lib.magrathea_serviceid_identity_group_count.restype = ctypes.c_size_t
lib.magrathea_serviceid_identity_group.argtypes = [P, ctypes.c_size_t]
lib.magrathea_serviceid_identity_group.restype = ctypes.c_char_p
lib.magrathea_serviceid_identity_version.argtypes = [P]

with open(os.path.join(directory, "cases.json")) as f:
    index = json.load(f)
with open(os.path.join(directory, index["chain"]), "rb") as f:
    chain = f.read()
cases = []
for c in index["cases"]:
    with open(os.path.join(directory, c["file"]), "rb") as f:
        cases.append((c, f.read()))
assert len(cases) > 10, len(cases)


def policy(prefix=None):
    p = lib.magrathea_serviceid_policy_new()
    assert p
    assert lib.magrathea_serviceid_policy_set_network(p, index["network"].encode()) == 0
    assert lib.magrathea_serviceid_policy_set_service(p, index["service"].encode()) == 0
    assert lib.magrathea_serviceid_policy_set_test_anchor(p, 1) == 0
    assert lib.magrathea_serviceid_policy_set_chain(p, chain, len(chain)) == 0
    if prefix:
        assert lib.magrathea_serviceid_policy_add_prefix(p, prefix.encode()) == 0
    rc = lib.magrathea_serviceid_policy_check(p)
    assert rc == 0, lib.magrathea_serviceid_strerror(rc)
    return p


def read(p, data):
    consumed, need, out = ctypes.c_size_t(), ctypes.c_size_t(), P()
    rc = lib.magrathea_serviceid_read(data, len(data), p, ctypes.byref(consumed), ctypes.byref(need),
                                      ctypes.byref(out))
    return rc, consumed.value, need.value, out


def identity(out):
    get = lambda n: getattr(lib, f"magrathea_serviceid_identity_{n}")(out).decode()  # noqa: E731
    n = lib.magrathea_serviceid_identity_group_count(out)
    groups = [lib.magrathea_serviceid_identity_group(out, i).decode() for i in range(n)]
    assert lib.magrathea_serviceid_identity_group(out, n) is None
    return dict(v=lib.magrathea_serviceid_identity_version(out), kind=get("kind"), device=get("device"),
                login=get("login"), source=get("source"), network=get("network"), service=get("service"),
                groups=groups)


def check_case(p, c, header):
    lib.magrathea_serviceid_policy_set_peer_address(p, c["remote"].encode())
    rc, consumed, _, out = read(p, header)
    if c["reason"] == "":
        assert rc == 0 and consumed == len(header), (c["name"], rc)
        ident = identity(out)
        lib.magrathea_serviceid_identity_free(out)
        assert ident["v"] == 2 and ident["kind"] == "device" and ident["login"], ident
        assert ident["network"] == index["network"] and ident["service"] == index["service"], ident
        return ident
    assert rc < 0 and not out, (c["name"], rc)
    reason = lib.magrathea_serviceid_reason(rc)
    assert reason is not None and reason.decode() == c["reason"], (c["name"], reason, c["reason"])
    return None


# Each case, and each cut of its header.
shared = policy()
p = lib.magrathea_serviceid_policy_dup(shared)
for c, header in cases:
    for n in range(len(header)):
        rc, _, need, out = read(p, header[:n])
        assert rc == NEED_MORE and need == (16 if n < 16 else len(header)) and not out, (c["name"], n, rc, need)
    ident = check_case(p, c, header)
    if ident:
        print("valid:", c["name"], ident)
lib.magrathea_serviceid_policy_free(p)

# 16 threads with copies of one policy (ctypes releases the GIL during the call).
errors = []


def worker():
    q = lib.magrathea_serviceid_policy_dup(shared)
    try:
        for _ in range(20):
            for c, header in cases:
                check_case(q, c, header)
    except AssertionError as e:
        errors.append(e)
    finally:
        lib.magrathea_serviceid_policy_free(q)


threads = [threading.Thread(target=worker) for _ in range(16)]
for t in threads:
    t.start()
for t in threads:
    t.join()
assert not errors, errors[:3]

# accept on a TCP connection: the loopback is a permitted prefix; the data after the header stays in the socket.
valid = next(h for c, h in cases if c["reason"] == "")
nat = policy("127.0.0.0/8")
listener = socket.create_server(("127.0.0.1", 0))
client = socket.create_connection(listener.getsockname())
server, _ = listener.accept()
client.sendall(valid + b"DATA")
out = P()
rc = lib.magrathea_serviceid_accept(server.fileno(), nat, ctypes.byref(out))
assert rc == 0, lib.magrathea_serviceid_strerror(rc)
print("accept:", identity(out))
lib.magrathea_serviceid_identity_free(out)
assert server.recv(16) == b"DATA"
# The same header again through the prefix: replay.
client2 = socket.create_connection(listener.getsockname())
server2, _ = listener.accept()
client2.sendall(valid)
rc = lib.magrathea_serviceid_accept(server2.fileno(), nat, ctypes.byref(out))
assert lib.magrathea_serviceid_reason(rc) == b"replay", rc
client3 = socket.create_connection(listener.getsockname())
server3, _ = listener.accept()
client3.sendall(valid[:20])
client3.close()
assert lib.magrathea_serviceid_accept(server3.fileno(), nat, ctypes.byref(out)) == ERR_IO
for s in (client, server, client2, server2, server3, listener):
    s.close()

# The fork case: the child gets ERR_FORKED at once (it does not hang); the parent continues.
pid = os.fork()
if pid == 0:
    rc, _, _, out = read(shared, valid)
    os._exit(0 if rc == ERR_FORKED and not out else 1)
_, status = os.waitpid(pid, 0)
assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
c0 = next(c for c, h in cases if c["reason"] == "")
p = lib.magrathea_serviceid_policy_dup(shared)
check_case(p, c0, valid)
lib.magrathea_serviceid_policy_free(p)
lib.magrathea_serviceid_policy_free(shared)
print(f"abi_test.py: {len(cases)} cases, all checks passed")
