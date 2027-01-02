# Plan 77 §4.5: the end of the warm-up of the mode certificate (services/identity-cert) in a VM test. The warm-up is
# always approximately 31 days + the longest lifetime of a certificate: there is no setting for it. The test starts
# the network in the past and then sets the clocks to the real time, as for hosts that were all off for DAYS days:
# 1. clock_back on the hosts of the network, before magrathea-server-init: 33 days back.
# 2. The test makes the network and enrolls the hosts. The gate opens with the first version report of the node.
# 3. end_warm_up stops the units of Magrathea on these hosts, sets the clocks forward and starts the units, two times:
#    each time the hosts were off for less than 30 days (the default idle limit of a device, which needs a login at
#    the device). The server node makes a new certificate for itself; each agent comes back through its bootstrap
#    certificate (90 days, as in the VM test resilience-single). The sessions have ended: the test logs in again.
# The server node needs pkgs.sqlite (the check of the gate, read only).
''
    import time as warm_up_time

    WARM_UP_STEPS = (20, 13)
    WARM_UP_DAYS = sum(WARM_UP_STEPS)

    def clock_back(*machines):
        for m in machines:
            m.succeed("systemctl stop systemd-timesyncd.service || true")
            m.succeed(f"date -s '-{WARM_UP_DAYS} days'")

    def state_query(node, sql):
        return node.succeed("db=$(find /var/lib/magrathea-server -name state.db | head -n 1); "
                            f"sqlite3 -readonly \"file:$db?mode=ro\" \"{sql}\"").strip()

    def reductions_of(node, device):
        # The active reductions of a device: with the mode certificate, only a caller with one has a row.
        assert state_query(node, f"SELECT count(*) FROM devices WHERE name = '{device}'") == "1", device
        return int(state_query(node, "SELECT count(*) FROM identity_reductions r JOIN devices d ON d.id = r.subject_id "
                               f"WHERE d.name = '{device}'"))

    def agent_has_certificate(m, timeout=300):
        # The operational certificate is in use, and it is valid now (the metric: the seconds until its end).
        m.wait_until_succeeds(
            "cmp -s /var/lib/magrathea/current/host.crt /var/lib/magrathea/current/operational.crt && "
            "test $(curl -sf http://127.0.0.1:9465/metrics | "
            "sed -n 's/^magrathea_agent_cert_expiry_seconds{kind=\"operational\"} //p' | cut -d. -f1) -gt 0",
            timeout=timeout)

    def end_warm_up(node, *hosts):
        for _ in range(60):
            until = state_query(node, "SELECT coalesce(identity_cert_from_ms, 0) FROM networks")
            if until != "0":
                break
            warm_up_time.sleep(2)
        now = int(node.succeed("date +%s"))
        left = int(until) / 1000 - now
        print(f"the warm-up: {left / 86400:.2f} days left")
        # About 31 days: a shorter warm-up is a fault, a longer one needs more days in this file.
        assert 30 * 86400 < left < WARM_UP_DAYS * 86400, left
        units = {}
        for m in (node, *hosts):
            units[m.name] = m.succeed("systemctl list-units --plain --no-legend --state=active "
                                      "'magrathea-*.service' 'magrathea-*.path' | awk '{print $1}'").split()
            print(f"{m.name}: {units[m.name]}")
        for days in WARM_UP_STEPS:
            for m in (node, *hosts):
                # The path units first: they start a service again.
                m.succeed("systemctl stop " + " ".join(sorted(units[m.name], key=lambda u: u.endswith(".service"))))
            for m in (node, *hosts):
                m.succeed(f"date -s '+{days} days'")
            for m in (node, *hosts):
                # The Nebula of the server node does not start with its ended certificate; its unit starts it again
                # (Restart=always), and it runs when the server process has made the new one.
                m.succeed("systemctl start --no-block " + " ".join(units[m.name]))
                if m is node:
                    m.wait_until_succeeds("systemctl is-active magrathea-server-nebula.service", timeout=120)
                    m.wait_for_open_port(4242)
            for m in hosts:
                agent_has_certificate(m)
''
