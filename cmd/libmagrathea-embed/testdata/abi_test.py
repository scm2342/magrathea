"""The Python test of libmagrathea-embed through ctypes (plan 73 §7, step e): the version, a refused configuration
with its text, the arguments, and the fork case. The full path is in the VM test.

Usage: python3 abi_test.py <path of libmagrathea-embed.so.0> <empty directory>
"""

import ctypes
import os
import sys

OK = 0
ERR_INVALID = -1
ERR_FORKED = -3
ERR_CONFIG = -4

lib = ctypes.CDLL(sys.argv[1])
directory = sys.argv[2]
os.chmod(directory, 0o700)

P = ctypes.c_void_p
lib.magrathea_embed_version.restype = ctypes.c_char_p
lib.magrathea_embed_strerror.restype = ctypes.c_char_p
lib.magrathea_embed_strerror.argtypes = [ctypes.c_int]
lib.magrathea_embed_config_new.restype = P
lib.magrathea_embed_config_free.argtypes = [P]
for name in ("join", "token", "token_file", "class", "instance", "state_dir"):
    getattr(lib, f"magrathea_embed_config_set_{name}").argtypes = [P, ctypes.c_char_p]
lib.magrathea_embed_config_set_wrapping_key.argtypes = [P, ctypes.c_char_p, ctypes.c_size_t]
lib.magrathea_embed_start.argtypes = [P, ctypes.POINTER(P), ctypes.POINTER(ctypes.c_void_p)]
lib.magrathea_embed_free.argtypes = [ctypes.c_void_p]

failed = False


def check(cond, what):
    global failed
    if not cond:
        print("FAIL:", what)
        failed = True


def start(c):
    e, err = P(), ctypes.c_void_p()
    rc = lib.magrathea_embed_start(c, ctypes.byref(e), ctypes.byref(err))
    text = ctypes.string_at(err.value).decode() if err.value else ""
    lib.magrathea_embed_free(err)
    return rc, e.value, text


check(lib.magrathea_embed_abi_version() == 0, "the ABI version")
check(lib.magrathea_embed_version() not in (None, b""), "the version")
check(lib.magrathea_embed_strerror(ERR_CONFIG).startswith(b"the configuration"), "strerror")
c = lib.magrathea_embed_config_new()
check(lib.magrathea_embed_config_set_wrapping_key(c, b"\0" * 31, 31) == ERR_INVALID, "a short wrapping key")
check(lib.magrathea_embed_config_set_join(c, b"MGJ1:NOT-A-JOIN-TEXT") == OK, "set_join")
check(lib.magrathea_embed_config_set_state_dir(c, directory.encode()) == OK, "set_state_dir")
rc, e, text = start(c)
check(rc == ERR_CONFIG and e is None and "join text" in text, f"a refused join text: {rc} {text}")
print("refused:", text)

pid = os.fork()
if pid == 0:
    bad = lib.magrathea_embed_config_set_join(c, b"x") != ERR_FORKED or lib.magrathea_embed_config_new() is not None
    os._exit(1 if bad else 0)
_, st = os.waitpid(pid, 0)
check(os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, "the child after fork()")
lib.magrathea_embed_config_free(c)
if failed:
    sys.exit(1)
print("abi_test.py: all passed")
