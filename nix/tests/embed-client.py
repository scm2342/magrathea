# The caller of the VM test embed (plan 73 step f): one connection to <address>:443 through the overlay. It prints the
# greeting of the instance, then sends "ping <n>" every <interval> seconds after a pause of <idle> seconds, and prints
# each answer or the end of the connection. Arguments: <address> <count> [<interval> [<idle>]].
import socket
import sys
import time

addr, count = sys.argv[1], int(sys.argv[2])
interval = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0
idle = float(sys.argv[4]) if len(sys.argv) > 4 else 0.0
s = socket.create_connection((addr, 443), timeout=20)
f = s.makefile("rb")
print(f.readline().decode().strip(), flush=True)
time.sleep(idle)
for n in range(count):
    try:
        s.sendall(f"ping {n}\n".encode())
        line = f.readline().decode().strip()
    except OSError as ex:
        print(f"error: {ex}", flush=True)
        sys.exit(2)
    if not line:
        print("closed", flush=True)
        sys.exit(3)
    print(line, flush=True)
    time.sleep(interval)
s.close()
