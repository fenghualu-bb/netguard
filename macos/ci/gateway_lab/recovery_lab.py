"""Autonomous controller trial, entirely inside the isolated VM.

Only this adapter writes application leases. The test changes fault inputs and
reads independent socket/capture outcomes. No manual open or repair command.
"""
import json
import os
import subprocess
import threading
import time

from lab import (A, B, CLIENT, LAN, SITE, SECOND, THIRD, PORT, TCP, UDP,
                 require, check_environment)
from netguard.admission import Admission, Path, Proof, Receipt, Transport
from netguard.auto_gate import AutoGate


now = time.monotonic_ns
MS = 1_000_000


class Controller(threading.Thread):
    def __init__(self, fence):
        super().__init__(daemon=True)
        self.fence = fence
        self.probe = fence.node
        self.end = threading.Event()
        self.failed = None
        self.mismatch = threading.Event()
        self.history = []
        self.enabled = False
        pin = Transport("mac0", CLIENT, "lan0", "192.0.2.0/30", (LAN,), PORT, 502)
        path = Path("boot", 1, "veth", A, pin)
        self.gate = AutoGate(Admission(path, confirmed=True, attached=True))

    def owned(self):
        info = json.loads(self.probe.cmd("ip -j -4 address show dev wan0"))
        return any(i["local"] == A for dev in info for i in dev["addr_info"])

    def stop_business(self):
        self.probe.cmd("nft flush set ip ng_guest clients")
        if self.enabled:
            self.fence.close()
            self.enabled = False

    def sync(self):
        # Replace the timed grant atomically. Never add time for a slow reload.
        deadline = self.gate.deadline(now())
        remaining = (deadline - now()) // MS - 250
        if remaining <= 0:
            self.stop_business()
            return
        script = ("flush set ip ng_guest clients\n" +
                  f"add element ip ng_guest clients {{ {CLIENT} timeout {remaining}ms }}\n")
        subprocess.run(["nsenter", "--net=/proc/" + self.probe.pid + "/ns/net", "--",
                        "nft", "-f", "-"], input=script, text=True, timeout=2, check=True)
        if now() + remaining * MS > deadline:
            self.stop_business()
            raise RuntimeError("kernel lifetime would exceed proof")
        if not self.enabled:
            self.probe.cmd("iptables -A FORWARD -j LAB_FORWARD")
            self.enabled = True

    def poll(self):
        if not self.fence.unchanged():
            self.stop_business()
            self.gate = self.gate.changed(now(), identity="veth")
            return "policy"
        if not self.owned() or (self.enabled and self.fence.revoked()):
            self.stop_business()
            self.gate = self.gate.changed(now(), identity="veth")
            return "lost"
        if not self.enabled:
            self.fence.prepare()
        self.gate = self.gate.begin(now())
        self.sync()  # cap even an in-flight probe at the independent kernel deadline
        a = self.gate.admission
        echoes = tuple(self.probe.call("probe", TCP, dst, A, False) for dst in (SITE, SECOND))
        if self.mismatch.is_set():
            # Exercise a conflicting authenticated response at the adapter
            # boundary. Actual wrong-source packets are tested separately.
            echoes = (echoes[0], B)
        receipts = tuple(Receipt(a.path, a.round_id, who, value)
                         for who, value in zip(("fixture-a", "fixture-b"), echoes))
        # The trusted fixture owns the terminal classifier and has no later NAT.
        # Positive echoes alone never confer this property on an opaque relay.
        proof = Proof(a.path, a.started_ns, a.started_ns + 6_000 * MS,
                      self.owned() and self.fence.unchanged() and not self.fence.revoked(),
                      receipts, a.round_id)
        self.gate = self.gate.finish(proof if all(echoes) else None, now())
        self.sync()
        return self.gate.reason

    def run(self):
        try:
            while not self.end.is_set():
                phase = self.poll()
                self.history.append((phase, self.enabled, now()))
                self.end.wait(.32)
        except BaseException as error:
            self.failed = error
        finally:
            try:
                self.stop_business()
            except BaseException as error:
                self.failed = self.failed or error

    def observe(self, phase, after, timeout=9):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.failed:
                raise self.failed
            if len(self.history) > after and self.history[-1][0] == phase:
                require(self.history[-1][1] == (phase == "verified"), "controller and gate diverged")
                return
            time.sleep(.02)
        raise RuntimeError("phase unavailable: " + phase + " history " + str(self.history[-6:]))


def exercise_recovery(fence, client, sink):
    check_environment()
    require(os.getpid() == 1, "guest-only test")
    ctl = Controller(fence)
    gw = fence.node

    def traffic(passes, held=False):
        # Only the two canary destinations carry probes. The third receiver
        # watches actual test business independently of the background loop.
        offset = len(sink.call("packets", THIRD))
        for proto in (TCP, UDP):
            observed = client.call("probe", proto, THIRD, None, held)
            require(observed == (A if passes else ""), "application socket outcome")
        time.sleep(.09)
        wire = sink.call("packets", THIRD)[offset:]
        if passes:
            require(len(wire) >= 2 and set(wire) == {A}, "missing positive control")
        else:
            require(not wire, "business escaped while diagnostic probes continued")
        if ctl.failed:
            raise ctl.failed

    def restored(mark):
        ctl.observe("verified", mark)
        rows = ctl.history[mark:]
        require(any(row[0] == "confirm_again" and not row[1] for row in rows),
                "reopened without a closed first round")
        traffic(True, held=True)

    ctl.start()
    try:
        restored(0)
        for why in ("unverified", "missing", "lost", "policy"):
            cut = len(ctl.history)
            rule = "OUTPUT -p tcp -d " + SECOND + " --dport " + str(PORT) + " -j REJECT"
            split = f"POSTROUTING -o wan0 -s {CLIENT} -d {THIRD} -j SNAT --to-source {B}"
            if why == "unverified":
                ctl.mismatch.set()
            elif why == "missing":
                gw.cmd("iptables -I " + rule)
            elif why == "policy":
                gw.cmd("iptables -t nat -I " + split)
            else:
                gw.cmd(f"ip addr del {A}/32 dev wan0")
            ctl.observe(why, cut)
            traffic(False, held=True)
            traffic(False)
            client.call("reset")
            # Synthetic fault ends here. The background loop alone discovers
            # the recovery, rechecks both endpoints and refreshes the kernel.
            cut = len(ctl.history)
            if why == "unverified":
                ctl.mismatch.clear()
            elif why == "missing":
                gw.cmd("iptables -D " + rule)
            elif why == "policy":
                gw.cmd("iptables -t nat -D " + split)
            else:
                gw.cmd(f"ip addr add {A}/32 dev wan0")
            restored(cut)
            print("PASS unattended " + why + ": existing/new TCP+UDP silent at independent receiver, "
                  "two fresh A rounds restore business automatically", flush=True)
    finally:
        ctl.end.set()
        ctl.join(6)
        require(not ctl.is_alive(), "controller failed to stop")
        if ctl.failed:
            raise ctl.failed
        client.call("reset")
