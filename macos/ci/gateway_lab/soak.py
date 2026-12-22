"""Long-running regression on a fresh GitHub VM with only loopback, never a real account."""
from collections import Counter
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from lab import check_environment, require, run
from channel import Denied, Receiver, fixture_tls
from client_session import ClientGroup, ClientScope
from web_group import send


FAULTS = ("other", "missing", "replay", "drop", "age", "redirect",
          "lost_ack", "suspend", "duplicate", "drip", "expiry", "wrong_host")


def reject(fn, allowed):
    try:
        fn()
    except Denied as exc:
        require(str(exc) in allowed, "unexpected cause " + str(exc))
        return
    require(False, "accepted a forbidden operation")


def exercise(a, b, tls, rounds, interval):
    shift = [0]
    group = ClientGroup("127.0.0.1", wall=lambda: time.time() + shift[0])
    destinations = [a, a, a]

    def writer(i):
        return ClientScope(group, tls, lambda: socket.create_connection(destinations[i].address, 1))

    clients = [writer(i) for i in range(3)]
    received, expected, counts = [], [], Counter()
    a.messages = b.messages = lambda path, version, body: (received.append(body) or "application/json", b"{}")
    start = time.monotonic()
    oldest = None
    baseline = len(os.listdir("/proc/self/fd"))

    def local(fn, reason):
        before = len(a.events), len(b.events)
        reject(fn, (reason,))
        require(before == (len(a.events), len(b.events)), "local denial sent bytes")

    for n in range(rounds):
        # Move each fault between all three local writers, in one long-lived group.
        index = (n + n // len(FAULTS)) % 3
        current, sibling, last = (clients[(index + i) % 3] for i in range(3))
        mode = FAULTS[n % len(FAULTS)]
        counts[mode] += 1
        for obj in clients:
            obj.recover()
        stale, withheld, fresh = (secrets.token_hex(16) for _ in range(3))
        oldest = oldest or stale
        first, second = len(a.events), len(b.events)
        cause = ("unverified observation",)
        failed_body = ("failed-%d" % n).encode()
        if mode == "other":
            destinations[index] = b
        elif mode == "suspend":
            shift[0] = 60
            cause = ("clock",)
        elif mode == "expiry":
            time.sleep(5.05)
            cause = ("paused",)
        else:
            a.fault = mode
            if mode in ("drop", "lost_ack", "drip"):
                cause = ("channel lost or invalid",)
                if mode == "drip":
                    cause += ("truncated or oversized",)
            elif mode == "duplicate":
                cause = ("ambiguous fields",)
            elif mode in ("age", "redirect"):
                cause = ("unexpected framing, cache, redirect or status",)
        if mode == "lost_ack":
            expected.append(failed_body)  # accepted once, no acknowledgment, never retry
        began = time.monotonic()
        reject(lambda: send(current, stale, failed_body), cause)
        if mode == "drip":
            elapsed = time.monotonic() - began
            require(1.5 <= elapsed < 2.8, "drip missed the two-second operation deadline")
        destinations[index], a.fault, shift[0] = a, None, 0
        events = a.events[first:] + b.events[second:]
        want = 0 if mode in ("expiry", "suspend") else 2 if mode in ("lost_ack", "replay") else 1
        require([tag for _, _, tag in events] == ["trace"] * want + ["business"] * (mode == "lost_ack")
                and len(b.events) - second == int(mode == "other") and received == expected,
                "wrong fault accounting")
        local(lambda: send(sibling, withheld, b"{}"), "paused")
        local(lambda: send(last, secrets.token_hex(16), b"{}"), "paused")
        sibling.recover()
        for used in (oldest, stale, withheld):
            local(lambda: send(sibling, used, b"{}"), "duplicate")
        body = ("fresh-%d" % n).encode()
        expected.append(body)
        require(send(sibling, fresh, body) == ("application/json", b"{}"), "fresh send rejected")
        require(received == expected and a.completed == len(expected) and not b.completed and not group._active,
                "missing, duplicate or wrong receiver delivery")
        if (n + 1) % len(FAULTS) == 0:
            require(len(os.listdir("/proc/self/fd")) <= baseline + 4, "socket count growing")
            require(all(peer == "::1" and tag == "trace" for _, peer, tag in b.events),
                    "business attempted on an unexpected path")
            print("CHECK rounds=%d elapsed=%.1fs accepted=%d other_diagnostics=%d" %
                  (n + 1, time.monotonic() - start, len(received), len(b.events)), flush=True)
        # Real elapsed time, no compressed clocks. One fault is simulated by a wall jump.
        time.sleep(max(0, start + (n + 1) * interval - time.monotonic()))

    group.revoke(hold=True)
    for obj in clients:
        local(obj.recover, "paused")
    for i, (stream, peer, tag) in enumerate(a.events):
        require(peer == "127.0.0.1" and (tag == "trace" or
                (tag == "business" and a.events[i-2:i] == [(stream, peer, "trace")] * 2)),
                "business did not follow two checks on the same socket")
    require(time.monotonic() - start >= rounds * interval and len(counts) == len(FAULTS)
            and min(counts.values()) * len(counts) == rounds
            and len(b.events) == counts["other"] and len(received) == rounds + counts["lost_ack"]
            and len(group._spent) == 4 * rounds and len(received) == len(set(received))
            and sum(tag == "business" for _, _, tag in a.events) == len(received), "incomplete coverage")
    print("PASS cycles=%d faults=%d elapsed=%.1fs A=%d B_business=0 unacknowledged_once=%d "
          "fresh_recoveries=%d no_replay=true hold_preserved=true" %
          (rounds, len(counts), time.monotonic() - start, len(received), counts["lost_ack"], rounds), flush=True)


def main():
    check_environment()
    require(os.getpid() == 1 and sys.flags.isolated and sys.argv[1:] in (["smoke"], ["two-hours"]),
            "dedicated disposable PID namespace required")
    run(["ip", "link", "set", "lo", "up"])
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    require(os.geteuid() != 0 and socket.if_nameindex() == [(1, "lo")], "expected unprivileged loopback")
    with tempfile.TemporaryDirectory(dir="/tmp") as folder:
        server, tls = fixture_tls(Path(folder))
    with Receiver(server, "127.0.0.1") as a, Receiver(server, "::1") as b:
        if sys.argv[1:] == ["smoke"]:
            exercise(a, b, tls, len(FAULTS), 0)
        else:
            exercise(a, b, tls, 360, 20)


if __name__ == "__main__":
    main()
