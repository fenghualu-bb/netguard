"""Single-target admission state machine. No root calls, files or network.

A controlled exit is a prerequisite. Only a trusted gateway adapter can provide
a Proof. No such adapter exists for a plain SOCKS service. No IPC or user
configuration is decoded into Proof, and the live legacy daemon cannot use it
as a flow grant. The kernel test runs this engine against a synthetic gateway.
The gateway must enforce expiry independently, even if the controller stops.
Neither stage() nor a previously rendered PF policy can do that for it.
"""
from dataclasses import dataclass, replace
from enum import Enum
from ipaddress import IPv4Address
from typing import Optional

from .policy import STRICT_TTL

MAX_PROOF_NS = STRICT_TTL * 1_000_000_000
RECEIVERS = frozenset(("fixture-a", "fixture-b"))


class Stage(Enum):
    UNKNOWN = "enforcement_unknown"
    CONNECT = "link_only"
    VERIFY = "verify_only"
    LOCKED = "manual_recheck"
    OPEN = "fixed_path"


@dataclass(frozen=True)
class Transport:
    """Trusted fixture pins. No client listener or shared helper identity is admissible."""
    interface: str
    source_ip: str
    tun: str
    tun_v4: str
    peer_ips: tuple
    peer_port: int
    helper_gid: int
    dhcp_server: Optional[str] = None


@dataclass(frozen=True)
class Path:
    # boot identity, network/config generation, pinned route and target
    boot: str
    generation: int
    identity: str
    target: str
    transport: Transport

    def valid(self):
        try:
            ip = IPv4Address(self.target)
            return (isinstance(self.boot, str) and bool(self.boot)
                    and isinstance(self.identity, str) and bool(self.identity)
                    and type(self.generation) is int and self.generation > 0
                    and isinstance(self.transport, Transport)
                    and type(self.transport.peer_ips) is tuple and bool(self.transport.peer_ips)
                    and type(self.transport.peer_port) is int and type(self.transport.helper_gid) is int
                    and str(ip) == self.target and not (ip.is_loopback or ip.is_link_local
                                                        or ip.is_multicast or ip.is_unspecified))
        except (TypeError, ValueError):
            return False


@dataclass(frozen=True)
class Receipt:
    # Authenticated by the simulated adapter, never parsed from a remote response.
    path: Path
    round_id: int
    receiver: str
    address: Optional[str]


@dataclass(frozen=True)
class Proof:
    path: Path
    issued_ns: int
    expires_ns: int
    enforced: bool
    # Only independent, non-account test receivers are admissible here.
    receipts: tuple
    round_id: int

    def matches(self, path, now_ns):
        return (path == self.path and path.valid() and self.enforced is True
                and type(now_ns) is int and type(self.round_id) is int and self.round_id > 0
                and type(self.issued_ns) is int and type(self.expires_ns) is int
                and 0 <= self.issued_ns <= now_ns < self.expires_ns <= self.issued_ns + MAX_PROOF_NS
                and type(self.receipts) is tuple and len(self.receipts) == len(RECEIVERS)
                and all(isinstance(r, Receipt) and r.path == path and type(r.round_id) is int
                        and r.round_id == self.round_id and r.address == path.target
                        and isinstance(r.receiver, str) for r in self.receipts)
                and {r.receiver for r in self.receipts} == RECEIVERS)


@dataclass(frozen=True)
class Admission:
    path: Path
    proof: Optional[Proof] = None
    incident: bool = False
    confirmed: bool = False
    attached: bool = False
    floor_ns: int = 0
    round_id: int = 1
    started_ns: int = 0

    def next_round(self, now_ns):
        """Only the controller starts rounds. A new check never extends the old grant."""
        if type(now_ns) is not int or now_ns < max(self.floor_ns, self.started_ns):
            return self.revoke(self.floor_ns)
        return replace(self, round_id=self.round_id + 1, started_ns=now_ns)

    def stage(self, now_ns):
        if (self.confirmed is not True or not self.path.valid()
                or type(now_ns) is not int or now_ns < max(self.floor_ns, self.started_ns)):
            return Stage.UNKNOWN
        if self.attached is not True:
            return Stage.CONNECT
        if (not self.proof or not self.proof.matches(self.path, now_ns)
                or self.proof.round_id > self.round_id or self.proof.issued_ns < self.floor_ns):
            return Stage.VERIFY
        return Stage.OPEN if self.incident is False else Stage.LOCKED

    def revoke(self, now_ns, *, identity=None, link=False, confirmed=False, incident=False):
        """Advance the epoch BEFORE scheduling asynchronous work. Locks are sticky."""
        next_path = replace(self.path, generation=self.path.generation + 1,
                            identity=self.path.identity if identity is None else identity)
        floor = max(self.floor_ns, self.started_ns, now_ns)
        return Admission(next_path, incident=(self.incident is not False or incident is not False),
                         confirmed=confirmed is True, attached=link is True,
                         floor_ns=floor, started_ns=floor)

    def receive(self, proof, now_ns):
        # Old workers never renew a new route. A delayed same-epoch conflict
        # is safety relevant even if an apparently good sample arrived first.
        if (not isinstance(proof, Proof) or proof.path != self.path
                or self.attached is not True or self.confirmed is not True):
            return self
        if type(now_ns) is not int or now_ns < max(self.floor_ns, self.started_ns):
            return self.revoke(self.floor_ns)
        if proof.enforced is not True:
            return self.revoke(now_ns, link=True)
        if type(proof.receipts) is not tuple:
            return self
        for receipt in proof.receipts:
            if not isinstance(receipt, Receipt) or receipt.path != self.path:
                continue
            addr = receipt.address
            try:
                different = bool(addr) and str(IPv4Address(addr)) != self.path.target
            except (ValueError, TypeError):
                different = bool(addr)
            if different:
                return self.revoke(now_ns, link=True, incident=True)
        # Ignore stale successes and repeated rounds even with a later issue timestamp.
        if (not proof.matches(self.path, now_ns) or proof.round_id != self.round_id
                or proof.issued_ns < max(self.floor_ns, self.started_ns)
                or proof.expires_ns > self.started_ns + MAX_PROOF_NS
                or (self.proof and (proof.round_id <= self.proof.round_id
                                    or proof.issued_ns <= self.proof.issued_ns))):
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
