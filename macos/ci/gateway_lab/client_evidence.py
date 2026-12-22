"""Single challenge accounting. No socket creation, PF mutations or retries."""
import re
import select
import time
from typing import NamedTuple


def peer_pair(output, source, port, server, stage):
    """One established socket in each direction in a single lsof -Fpfn read.

    Preserve only the stage and counts on failure. A different connection
    must never substitute for an already lost peer, even from the same PID.
    """
    if (output.stderr or not output.stdout.endswith("\n") or len(output.stdout) > 1048576
            or source == port or not all(0 < key < 65536 for key in (source, port))):
        raise RuntimeError("incomplete TCP inventory at " + stage)
    mine = f"n127.0.0.1:{source}->127.0.0.1:{port}"
    theirs = f"n127.0.0.1:{port}->127.0.0.1:{source}"
    pid = fd = None
    owners = set()
    seen = set()
    clients, servers = [], []
    for line in output.stdout.splitlines():
        if fd is None and re.fullmatch(r"p[1-9][0-9]{0,9}", line):
            pid = int(line[1:])
            if pid in owners:
                raise RuntimeError("duplicate TCP process field at " + stage)
            owners.add(pid)
        elif pid and fd is None and re.fullmatch(r"f(?:0|[1-9][0-9]{0,9})", line):
            fd = int(line[1:])
        elif fd is not None and (pid, fd) not in seen and re.fullmatch(r"n[^\s\x00]+->[^\s\x00]+", line):
            seen.add((pid, fd))
            if line == mine:
                clients.append((pid, fd))
            elif line == theirs:
                servers.append((pid, fd))
            fd = None
        else:
            raise RuntimeError("unexpected TCP inventory field at " + stage)
    if (output.returncode or fd is not None or owners != {row[0] for row in seen}
            or len(clients) != 1 or clients[0][0] == server[0]
            or servers != [server]):
        raise RuntimeError("TCP peer not proven at %s, read_ok=%s client_rows=%d server_rows=%d "
                           "expected_server=%s" % (stage, output.returncode == 0, len(clients),
                                                   len(servers), servers == [server]))
    return clients[0]


class Observation(NamedTuple):
    before: int
    hits: int
    outcome: str
    elapsed_ms: int

    @property
    def denied(self):
        # Neither an early reset nor a quiet timeout can prove isolation.
        return self.before >= 0 and self.hits > 0


def measure(conn, challenge, count):
    def ready(seconds):
        return bool(select.select([conn], [], [], seconds)[0])

    def closed():
        try:
            if conn.recv(16):
                raise RuntimeError("client sent data after revocation")
        except ConnectionResetError:
            return "reset"
        return "EOF"

    before = count()
    if ready(0):
        raise RuntimeError("challenged connection already readable")
    start = time.monotonic()
    conn.sendall(challenge)
    outcome = closed() if ready(1.5) else "quiet"
    elapsed = time.monotonic() - start
    if elapsed < 0:
        raise RuntimeError("invalid observation clock")
    # EOF may arrive before the kernel counter is sampled. Use one fixed
    # interval for all outcomes, even when the first read returns early.
    if elapsed < 1.5:
        time.sleep(1.5 - elapsed)
    hits = count() - before
    if outcome == "quiet" and ready(0):
        outcome = closed()
    return Observation(before, hits, outcome, int(elapsed * 1000))
