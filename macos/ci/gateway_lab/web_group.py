"""Multi-writer cancellation test inside the hosted VM network namespace."""
import secrets
import socket
import threading

from channel import Denied, Receiver
from client_session import ClientGroup, ClientScope
from lab import require


def send(scope, transaction, body):
    return scope.messages(transaction, "/v1/messages", "2023-06-01", body)


def must_deny(call, reason):
    try:
        call()
    except Denied as exc:
        require(str(exc) == reason, "unexpected denial " + str(exc))
    else:
        require(False, "unexpected receipt")


def exercise(server, tls):
    now = [100]
    offset = [0]
    group = ClientGroup("127.0.0.1", clock=lambda: now[0], wall=lambda: now[0] + offset[0])
    with Receiver(server, "127.0.0.1") as a, Receiver(server, "::1") as b:
        sites = [a, a, a]
        writers = [ClientScope(group, tls, lambda i=i: socket.create_connection(sites[i].address, timeout=2))
                   for i in range(3)]
        first, second, third = writers
        deliveries, results = [], []
        arrived, release, responded = (threading.Event() for _ in range(3))
        original = secrets.token_hex(16)
        busy = secrets.token_hex(16)

        def receive(path, version, body):
            deliveries.append(body)
            if body == b'{"inflight":true}':
                arrived.set()
                if not release.wait(5):
                    results.append("fixture timeout")
                responded.set()
            return "application/json", b"{}"

        def inflight():
            try:
                send(first, original, b'{"inflight":true}')
            except Denied as exc:
                results.append(str(exc))
            else:
                results.append("wrong success")

        def local_only(operation, why):
            before = len(a.events), len(b.events)
            must_deny(operation, why)
            require(before == (len(a.events), len(b.events)), "unexpected traffic on local denial")

        a.messages = receive
        for writer in writers:
            writer.recover()
        task = threading.Thread(target=inflight)
        task.start()
        try:
            require(arrived.wait(2), "missing pending message")
            local_only(lambda: send(first, busy, b"{}"), "busy")
            local_only(lambda: send(third, busy, b"{}"), "duplicate")
            sites[1] = b
            must_deny(lambda: send(second, secrets.token_hex(16), b"{}"), "unverified observation")
            task.join(.8)
            require(not task.is_alive() and not responded.is_set() and results == ["channel lost or invalid"],
                    "peer mismatch did not interrupt a pending reply")
            for writer in writers:
                local_only(lambda: send(writer, secrets.token_hex(16), b"{}"), "paused")
        finally:
            release.set()
            task.join(3)
        require(responded.wait(1), "server lost the accepted operation")
        first.recover()
        withheld = secrets.token_hex(16)
        local_only(lambda: send(third, withheld, b"{}"), "paused")
        local_only(lambda: send(first, withheld, b"{}"), "duplicate")
        local_only(lambda: send(first, original, b"{}"), "duplicate")
        sites[1] = a
        second.recover()
        local_only(lambda: send(second, original, b"{}"), "duplicate")
        local_only(lambda: send(second, busy, b"{}"), "duplicate")
        print("PASS busy action cannot be replayed by a sibling before or after recovery", flush=True)
        require(send(second, secrets.token_hex(16), b'{"new":true}') == ("application/json", b"{}"),
                "fresh verified send failed")
        now[0] += 5
        local_only(lambda: send(first, secrets.token_hex(16), b"{}"), "paused")
        local_only(lambda: send(second, secrets.token_hex(16), b"{}"), "paused")
        third.recover()
        now[0] -= 1
        local_only(lambda: send(third, secrets.token_hex(16), b"{}"), "clock")
        now[0] += 1
        local_only(lambda: send(third, secrets.token_hex(16), b"{}"), "paused")
        for shift in (90, -30, None, float("nan")):
            first.recover()
            second.recover()
            offset[0] = shift
            local_only(lambda: send(first, secrets.token_hex(16), b"{}"), "clock")
            offset[0] = 0
            local_only(lambda: send(second, secrets.token_hex(16), b"{}"), "paused")
        print("PASS simulated sleep, clock rollback, missing and invalid time revoked sibling leases", flush=True)
        group.revoke(hold=True)
        for writer in writers:
            local_only(writer.recover, "paused")
        require(deliveries == [b'{"inflight":true}', b'{"new":true}'] and a.completed == 2
                and [event[2] for event in b.events] == ["trace"] and not b.completed
                and not group._active and results == ["channel lost or invalid"], "incorrect final receipts")
        print("PASS three writers share revocation only, interrupted pending reply, no replay across writers, "
              "no stale, expired, reversed clock or held use, B received only one diagnostic", flush=True)
