"""Interrupt the entire guest writer, including its timeout thread, at the last ready callback."""
import multiprocessing
import os
import signal
import time

from broker_lab import Readiness
from channel import Driver
from lab import A, B, check_environment, require
from origin_lab import BROKER, blocked, connect, inconsistent, take, worker


def sender(pipe, tls):
    os.setgroups([])
    os.setgid(BROKER)
    os.setuid(BROKER)
    require(os.geteuid() == BROKER and os.getppid() == 1, "only a disposable writer")

    def dial():
        sock, hint = connect()
        if inconsistent(hint):
            sock.close()
            raise RuntimeError("unexpected binding in fault fixture")
        return sock

    state = Readiness()
    probe = Driver(A, tls, dial, budget=.75)
    checkpoints = 0

    def ready():
        nonlocal checkpoints
        checkpoints += 1
        yes = state.candidate()
        if checkpoints == 5:
            # Deliberately capture a *good* value and return it when resumed.
            # The I/O lifetime must still be checked after this callback.
            require(yes, "missed initial readiness window")
            pipe.send("before-write")
            require(pipe.poll(5) and pipe.recv() == "continue", "missing release")
        return yes

    writer = Driver(A, tls, dial, ready=ready, budget=.75)
    require(state.send(writer) == "paused" and not checkpoints, "fresh worker inherited a grant")
    state.observe(probe)
    state.observe(probe)
    outcome = state.send(writer)
    if outcome != "delivered":
        require(state.send(writer) == "paused", "ambiguous submission retried on an old grant")
    pipe.send((outcome, checkpoints, state.snapshot()))


def exercise(client, sink, observer, relay, tls):
    check_environment()
    require(os.getpid() == 1, "dedicated hosted PID namespace only")
    mp = multiprocessing.get_context("fork")

    def log():
        observer.send(("events", None))
        return take(observer)

    def check(start, count, peer, traces, posted):
        events, total = log()
        seen = events[start:]
        require(total == count + int(posted) and
                [tag for _, ip, tag in seen if ip == peer] == ["trace"] * traces + ["business"] * int(posted)
                and len(seen) == traces + int(posted), "unexpected destination, delivery or replay")
        if traces == 6:
            ids = [conn for conn, _, _ in seen]
            require(len(set(ids)) == 3 and ids[0::2][:3] == ids[1::2] and
                    (not posted or ids[-1] == ids[-2]), "a diagnostic was borrowed from another socket")

    relay.advertise("zero")
    for action in ("control", "stop", "kill", "wrong", "new"):
        relay.cut()
        relay.choose("B" if action == "wrong" else "A")
        prior, count = log()
        parent, child = mp.Pipe()
        proc = mp.Process(target=worker, args=(child, client.pid, sender, tls))
        proc.start()
        child.close()
        try:
            if action != "wrong":
                require(take(parent) == "before-write", "writer did not reach the last callback")
                check(len(prior), count, A, 6, False)
                require(relay.stats()["active"] >= 1, "missing active TLS stream")
                if action == "stop":
                    os.kill(proc.pid, signal.SIGSTOP)
                    pid, status = os.waitpid(proc.pid, os.WUNTRACED)
                    require(pid == proc.pid and os.WIFSTOPPED(status) and
                            os.WSTOPSIG(status) == signal.SIGSTOP, "writer did not freeze")
                    relay.choose("B")  # only future TCP connections can use this choice
                    time.sleep(1.2)  # longer than both the ready lifetime and the I/O deadline
                    check(len(prior), count, A, 6, False)
                    parent.send("continue")
                    os.kill(proc.pid, signal.SIGCONT)
                elif action == "kill":
                    proc.kill()
                else:
                    parent.send("continue")
            if action != "kill":
                outcome, checkpoints, (valid, attempts, vetoes, _) = take(parent)
                want = {"wrong": "paused", "stop": "unconfirmed"}.get(action, "delivered")
                require(outcome == want and attempts == 2 and checkpoints == (0 if action == "wrong" else 5)
                        and valid == (want == "delivered") and vetoes == (0 if valid else 2 if action == "wrong" else 1),
                        "writer did not account for the injected fault")
            proc.join(4)
            require(proc.exitcode == (-signal.SIGKILL if action == "kill" else 0), "unexpected process exit")
            # Inspect before severing any remaining connection in the test relay.
            time.sleep(.2)
            check(len(prior), count, B if action == "wrong" else A, 2 if action == "wrong" else 6,
                  action in ("control", "new"))
        finally:
            parent.close()
            if proc.is_alive():
                proc.kill()
                proc.join(3)
        if action == "kill":
            blocked(client, sink, relay)
        print("PASS pre-write process fault", action, "independent TLS events and delivery count", flush=True)
    relay.advertise(None)
    print("PASS whole writer and timer frozen beyond expiry, no stale write, killed writer not replayed, "
          "wrong restart paused, fresh A restored", flush=True)
