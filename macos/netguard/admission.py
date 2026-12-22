"""Single-target admission state machine. No root calls, files or network.

A controlled exit is a prerequisite. Only a trusted gateway adapter can provide
a Proof. No such adapter exists for a plain SOCKS service. No IPC or user
configuration is decoded into Proof, and the live legacy daemon cannot use it
as a flow grant. The kernel test runs this engine against a synthetic gateway.
"""
from dataclasses import dataclass, replace
from enum import Enum
from ipaddress import IPv4Address
from typing import Optional


class Stage(Enum):
    UNKNOWN = "enforcement_unknown"
    CONNECT = "link_only"
    VERIFY = "verify_only"
    LOCKED = "manual_recheck"
    OPEN = "fixed_path"


@dataclass(frozen=True)
class Path:
    # boot identity, network/config generation, pinned route and target
    boot: str
    generation: int
    identity: str
    target: str

    def valid(self):
        try:
            ip = IPv4Address(self.target)
            return (isinstance(self.boot, str) and bool(self.boot)
                    and isinstance(self.identity, str) and bool(self.identity)
                    and type(self.generation) is int and self.generation > 0
                    and str(ip) == self.target and not (ip.is_loopback or ip.is_link_local
                                                        or ip.is_multicast or ip.is_unspecified))
        except (TypeError, ValueError):
            return False


@dataclass(frozen=True)
class Proof:
    path: Path
    issued_ns: int
    expires_ns: int
    enforced: bool
    # Only independent, non-account test receivers are admissible here.
    receipts: tuple

    def matches(self, path, now_ns):
        return (path == self.path and path.valid() and self.enforced is True
                and type(self.issued_ns) is int and type(self.expires_ns) is int
                and 0 <= self.issued_ns <= now_ns < self.expires_ns
                and self.receipts == (path.target, path.target))


@dataclass(frozen=True)
class Admission:
    path: Path
    proof: Optional[Proof] = None
    incident: bool = False
    confirmed: bool = False
    attached: bool = False
    floor_ns: int = 0

    def stage(self, now_ns):
        if (self.confirmed is not True or not self.path.valid()
                or type(now_ns) is not int or now_ns < self.floor_ns):
            return Stage.UNKNOWN
        if self.attached is not True:
            return Stage.CONNECT
        if not self.proof or not self.proof.matches(self.path, now_ns):
            return Stage.VERIFY
        return Stage.OPEN if self.incident is False else Stage.LOCKED

    def revoke(self, now_ns, *, identity=None, link=False, confirmed=False, incident=False):
        """Advance the epoch BEFORE scheduling asynchronous work. Locks are sticky."""
        next_path = replace(self.path, generation=self.path.generation + 1,
                            identity=self.path.identity if identity is None else identity)
        return Admission(next_path, incident=(self.incident is not False or incident is not False),
                         confirmed=confirmed is True, attached=link is True,
                         floor_ns=max(self.floor_ns, now_ns))

    def receive(self, proof, now_ns):
        # Old workers never renew a new route. A delayed same-epoch conflict
        # is safety relevant even if an apparently good sample arrived first.
        if proof.path != self.path or self.attached is not True or self.confirmed is not True:
            return self
        for addr in proof.receipts:
            try:
                different = bool(addr) and str(IPv4Address(addr)) != self.path.target
            except (ValueError, TypeError):
                different = bool(addr)
            if different:
                return self.revoke(now_ns, link=True, incident=True)
        # A lost enforcement guarantee revokes immediately. A diagnostic
        # timeout alone never renews anything and cannot extend the deadline.
        if proof.enforced is not True:
            return self.revoke(now_ns, link=True)
        if (not proof.matches(self.path, now_ns) or proof.issued_ns < self.floor_ns
                or (self.proof and proof.issued_ns <= self.proof.issued_ns)):
            return self
        return replace(self, proof=proof, floor_ns=proof.issued_ns)

    def acknowledge(self, actor_confirmed, fresh_proof, now_ns):
        """The controller must separately authenticate the local operator."""
        if actor_confirmed is not True or self.stage(now_ns) is not Stage.LOCKED:
            return self
        checked = self.receive(fresh_proof, now_ns)
        if checked is self or checked.stage(now_ns) is not Stage.LOCKED:
            return checked
        return replace(checked, incident=False)
