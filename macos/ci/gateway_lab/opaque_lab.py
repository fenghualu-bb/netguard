"""Hosted guest only. Model an opaque relay's last-hop choices, not the SOCKS protocol.

All addresses are fixture literals on lab.py's private veth tree. The client owns
the deny rule. The simulated provider cannot supply proof of a final filter.
"""
from contextlib import ExitStack
import os
import time

from lab import (A, B, CLIENT, LAN, PORT, SECOND, SINK, SITE, SITES, TCP, THIRD, UDP,
                 check_environment, require)
from netguard.admission import Admission, Path, Proof, Receipt, Stage, Transport
from netguard.auto_gate import AutoGate


def exercise_opaque(client, gw, sink):
    """Before Gateway(gw), run disposable positive controls around a local refusal."""
    check_environment()
    require(os.getpid() == 1 and len({client.pid, gw.pid, sink.pid}) == 3,
            "opaque test requires the three private lab nodes")
    now = time.monotonic_ns

    def exchange(node, requests, expected):
        # Each call opens new sockets. A timeout alone is never evidence of denial.
        time.sleep(.05)
        offset = len(sink.call("packets"))
        replies = tuple(node.call("probe", kind, dst, A if node is gw else None, False)
                        for kind, dst in requests)
        time.sleep(.08)
        packets = sink.call("packets")[offset:]
        require(replies == (expected,) * len(requests), "unexpected opaque lab echo")
        if expected:
            require(len(packets) >= len(requests) and set(packets) == {expected},
                    "opaque lab wire and echo disagree")
        else:
            require(not packets, "unadmitted traffic reached a receiver")
        return replies

    def drops():
        rows = client.cmd("iptables -nvxL NG_OPAQUE").splitlines()
        counts = [int(row[0]) for row in map(str.split, rows) if len(row) > 2 and row[2] == "DROP"]
        require(len(counts) == 1, "missing client-side deny counter")
        return counts[0]

    def apply_client_policy(allowed):
        # Synthetic business traffic only. Use the same chain in both controls
        # and in the refusal test so a broken path cannot look like a safe deny.
        action = "ACCEPT" if allowed is True else "DROP"
        client.cmd("iptables -R NG_OPAQUE 1 -j " + action)

    pair = ((TCP, SITE), (TCP, SECOND))
    business = ((TCP, THIRD), (UDP, THIRD))
    with ExitStack() as cleanup:
        def temporary(node, add, remove):
            node.cmd(add)
            cleanup.callback(node.cmd, remove)

        # Leave the original /24 via wan1 intact. These three host routes and
        # the fixture-only translations disappear before the controlled lab.
        for destination in (SITE, SECOND, THIRD):
            route = f"{destination}/32 via {SINK} dev wan0"
            temporary(gw, "ip route add " + route, "ip route del " + route)

        def translate(destination, address):
            rule = f"POSTROUTING -s {CLIENT} -d {destination} -o wan0 -j SNAT --to-source {address}"
            temporary(gw, "iptables -t nat -I " + rule, "iptables -t nat -D " + rule)

        temporary(client, "iptables -N NG_OPAQUE", "iptables -X NG_OPAQUE")
        temporary(client, "iptables -A NG_OPAQUE -j DROP", "iptables -D NG_OPAQUE 1")
        jump = f"OUTPUT -o mac0 -s {CLIENT} -d {SITES} -j NG_OPAQUE"
        temporary(client, "iptables -I " + jump, "iptables -D " + jump)
        translate(SITES, A)
        apply_client_policy(True)  # positive control before the controller is attached
        exchange(client, business, A)
        translate(THIRD, B)
        exchange(client, pair, A)
        exchange(client, business, B)
        exchange(client, pair, A)
        print("PASS opaque control: A/A checks bracket separate TCP and UDP arrivals from B", flush=True)

        # Even a site sampled just now can change source on its next connection.
        translate(SITE, B)
        exchange(client, ((TCP, SITE),), B)
        exchange(client, ((TCP, SECOND),), A)
        print("PASS opaque control: next TCP connection to the same receiver switched A to B", flush=True)

        # Never depend on the provider to block client packets. Start closed.
        apply_client_policy(False)
        pins = Transport("mac0", CLIENT, "lan0", "192.0.2.0/30", (LAN,), PORT, 502)
        path = Path("opaque-guest", 1, "unchanged-local-link", A, pins)
        gate = AutoGate(Admission(path, confirmed=True, attached=True))
        for _ in range(2):
            start = now()
            pending = gate.begin(start)
            require(pending.pending, "opaque check did not start")
            state = pending.admission
            # Separate diagnostic sockets stay live while the client gate is closed.
            results = exchange(gw, pair, A)
            receipts = tuple(Receipt(state.path, state.round_id, name, value)
                             for name, value in zip(("fixture-a", "fixture-b"), results))
            proof = Proof(state.path, start, start + 6_000_000_000, False, receipts, state.round_id)
            instant = now()
            gate = pending.finish(proof, instant)
            stage, deadline = gate.admission.stage(instant), gate.deadline(instant)
            require(gate.reason == "no_filter" and stage is not Stage.OPEN and deadline == 0,
                    "missing final filter must deny a fresh pair")
            apply_client_policy(stage is Stage.OPEN and deadline > instant)
            before = drops()
            for request in business:
                exchange(client, (request,), "")
                count = drops()
                require(count > before, "client gate did not see a business attempt")
                before = count
        print("PASS opaque refusal: two fresh A/A rounds, no grant, client drops and zero wire arrivals",
              flush=True)

        # Lab-only positive control, outside AutoGate. Nothing downstream changes.
        apply_client_policy(True)
        exchange(client, business, B)
        print("PASS opaque post-control: same receiver and provider still carry B", flush=True)
