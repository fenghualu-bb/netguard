"""Experimental single-target controller, no OS calls or persisted permissions.

An untrusted relay can report addresses, never the enforcement bit. The latter
belongs to the final packet filter. The controller can only narrow its reach.
The OS adapter must enforce each deadline in the data plane and invalidate
the previous path before beginning a new one. Not connected to the daemon.
"""
from dataclasses import dataclass, replace
from typing import Optional

from .admission import Admission, MAX_PROOF_NS, Proof, Stage


CHECK_NS = 2_000_000_000


@dataclass(frozen=True)
class AutoGate:
    """Single writer. A miss clears the streak. An administrator hold survives."""
    admission: Admission
    last: Optional[Proof] = None
    pending: bool = False
    clock_ns: int = 0
    reason: str = "waiting"

    def __post_init__(self):
        if self.admission.proof is not None and self.admission.proof is not self.last:
            raise ValueError("cannot import a live permission")

    def _hold(self, now_ns, reason, **changes):
        a = self.admission
        changes.setdefault("link", a.attached)
        changes.setdefault("confirmed", a.confirmed)
        if type(now_ns) is not int or now_ns < self.clock_ns:
            now_ns = self.clock_ns
            reason = "clock"
        # Do not set the administrative incident bit on an ordinary address
        # change. revoke() preserves any lock that predated the outage.
        return AutoGate(a.revoke(now_ns, **changes), clock_ns=now_ns, reason=reason)

    def changed(self, now_ns, *, identity, attached=True, confirmed=True, transport=None):
        """Link down/up, wake, replacement tunnel, route or proxy change."""
        new = self._hold(now_ns, "path", identity=identity, link=attached, confirmed=confirmed)
        if transport is not None:
            a = new.admission
            new = replace(new, admission=replace(a, path=replace(a.path, transport=transport)))
        return new

    def tick(self, now_ns):
        a = self.admission
        if type(now_ns) is not int or now_ns < max(self.clock_ns, a.floor_ns, a.started_ns):
            return self._hold(now_ns, "clock")
        if self.pending and now_ns >= a.started_ns + CHECK_NS:
            return self._hold(now_ns, "timeout")
        if self.last and not self.last.matches(a.path, now_ns):
            return self._hold(now_ns, "expired")
        return replace(self, clock_ns=now_ns)

    def begin(self, now_ns):
        current = self.tick(now_ns)
        if current.pending:
            current = current._hold(now_ns, "missed")
        a = current.admission
        if (type(now_ns) is not int or now_ns < current.clock_ns
                or a.stage(now_ns) in (Stage.UNKNOWN, Stage.CONNECT)):
            return current
        return replace(current, admission=a.next_round(now_ns), pending=True)

    def finish(self, proof, now_ns):
        """One terminal event per round. Stale input can never open a path."""
        current = self.tick(now_ns)
        a = current.admission
        if not isinstance(proof, Proof):
            return current._hold(now_ns, "missing")
        if proof.path != a.path:
            return current  # no cross-path renewal or stale worker interference
        if proof.enforced is not True:
            return current._hold(now_ns, "no_filter")
        if not (current.pending and proof.round_id == a.round_id):
            # A positive replay does not count. A contemporaneous contradictory
            # result is sufficient to stop traffic even if it arrived late.
            if proof.matches(a.path, now_ns):
                return current
            return current._hold(now_ns, "conflict")
        if (not proof.matches(a.path, now_ns)
                or proof.issued_ns < a.started_ns
                or proof.expires_ns > a.started_ns + MAX_PROOF_NS):
            return current._hold(now_ns, "unverified")
        prior = current.last
        if prior is None:
            # The first good pair is evidence only; PF cannot see an open grant.
            return replace(current, pending=False, last=proof, reason="confirm_again")
        if prior.round_id + 1 != proof.round_id or prior.issued_ns >= proof.issued_ns:
            return current._hold(now_ns, "replay")
        admitted = a.receive(proof, now_ns)
        if admitted.proof is not proof:
            return current._hold(now_ns, "rejected")
        return replace(current, admission=admitted, pending=False, last=proof,
                       reason="held" if admitted.incident else "verified")

    def deadline(self, now_ns):
        """Zero means close, otherwise return the latest permitted absolute time."""
        cur = self.tick(now_ns)
        if cur.admission.stage(now_ns) is not Stage.OPEN:
            return 0
        expiry = cur.admission.proof.expires_ns
        return min(expiry, cur.admission.started_ns + CHECK_NS) if cur.pending else expiry
