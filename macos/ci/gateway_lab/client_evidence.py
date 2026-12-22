"""Single challenge accounting. No socket creation, PF mutations or retries."""
import select
import time
from typing import NamedTuple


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
