"""Exercise the real guest PF transition from the same TLS verifier as the CLI.

Only the fixed localhost listener can ever be armed. A diagnostic response
cannot grant external forwarding or authorize TLS for any other connection.
"""
from pathlib import Path
import select
import socket
import tempfile
import time

from channel import Denied, Receiver, fixture_tls
from client_evidence import measure
from client_fence import LOOP, control, guest, require
from client_session import ClientGroup, ClientScope


class AdmissionReceipt:
    """Single-use permission for one fixture listener, never for an upstream."""
    def __init__(self, gate, start):
        self.listener = gate
        self.address = gate.getsockname()
        self.started = start

    def consume(self, gate):
        owner, self.listener = self.listener, None
        now = (time.monotonic(), time.time())
        deltas = [current - start for current, start in zip(now, self.started)]
        require(owner is gate and self.address == gate.getsockname()
                and all(0 <= d < 5 for d in deltas) and abs(deltas[0] - deltas[1]) < 1,
                "stale or mismatched receipt")


def recover_local(replace, gate):
    """Even a supervised restart must run two new TLS sessions first."""
    with tempfile.TemporaryDirectory(dir="/private/tmp") as folder:
        server, tls = fixture_tls(Path(folder))
    with Receiver(server, LOOP) as a:
        verifier = LocalAdmission(replace, tls, sealed=True)
        require(verifier.check((a, a), gate), "new local pair rejected")
        require(len(a.events) == 4 and len({e[0] for e in a.events}) == 2 and not a.completed
                and all(tag == "trace" for _, _, tag in a.events), "not two independent sessions")
        print("PASS two fresh TLS sessions before local listener admission", flush=True)


def prepare_cut():
    # Only the disposable TLS context can be prepared early. The independent
    # wrong-source observation and PF transition still require a live client.
    with tempfile.TemporaryDirectory(dir="/private/tmp") as folder:
        return fixture_tls(Path(folder))


def cut_live(conn, challenge, pf, replace, contexts, recheck):
    """A hostile local sink signals acceptance *after* an independent veto.

    This fixture never connects to an upstream. A positive control with
    the same challenge must have produced real bytes on a separate stream.
    """
    source = conn.getpeername()[1]
    require(conn.getsockname()[0] == conn.getpeername()[0] == LOOP
            and challenge in (b"HTTP/1.1 200 Connection established\r\n\r\n",
                              b"\x89\x02ok"), "unexpected challenge")
    server, tls = contexts
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with Receiver(server, "::1") as wrong:
        veto = LocalAdmission(lambda _: replace(None, source=source), tls)
        require(not veto.check((wrong,), None) and veto.sealed and not wrong.completed
                and len(wrong.events) == 1 and wrong.events[0][-1] == "trace", "missing live B observation")
        require(not select.select([conn], [], [], .1)[0], "connection closed or received early data")
        recheck()
        require(not select.select([conn], [], [], 0)[0], "connection ended during peer validation")
        print("PASS original signed peer still owns the challenged connection after veto", flush=True)
        result = measure(conn, challenge, lambda: pf.packet_count("ng_vm_inflight"))
        print("OBS signed challenge pre-existing hits, outcome, elapsed ms", result.before, result.outcome,
              result.elapsed_ms, flush=True)
        print("OBS signed exact established socket PF denials after challenge", result.hits, flush=True)
        require(result.denied, "no packet on challenged tuple")
        print("PASS live signed socket sealed by wrong-source TLS observation, "
              "exact PF hits and no client payload at the same sink", flush=True)


class LocalAdmission:
    def __init__(self, replace, tls, *, sealed=False):
        self._replace = replace
        self._group = ClientGroup(LOOP)
        self._scope = ClientScope(self._group, tls, self._dial)
        self._destination = iter(())
        self.sealed = sealed

    def _dial(self):
        return socket.create_connection(next(self._destination).address, timeout=2)

    def check(self, sites, gate):
        start = (time.monotonic(), time.time())
        self._destination = iter(sites)
        try:
            self._scope.recover()
        except Exception as exc:
            if not self.sealed:
                self._replace(None)
                self.sealed = True
            if isinstance(exc, Denied) and str(exc) == "unverified observation":
                return False
            raise
        if self.sealed:
            self._replace(gate, receipt=AdmissionReceipt(gate, start))
            self.sealed = False
        return True


def exercise(user, pf, gate, fresh, replace):
    require(user == guest(), "unexpected operator")
    with tempfile.TemporaryDirectory(dir="/private/tmp") as folder:
        server, tls = fixture_tls(Path(folder))
    with Receiver(server, LOOP) as a, Receiver(server, "::1") as b:
        verifier = LocalAdmission(replace, tls)
        # Use the same persistent supervisor on every fault and recovery.
        require(verifier.check((a, a), gate), "good baseline missing")
        require(not verifier.check((b,), gate) and verifier.sealed, "drift did not seal the port")
        control(user, pf, gate, False, "ng_vm_sealed")
        control(user, pf, fresh, False, "ng_vm_tcp4")
        a.fault = "missing"
        require(not verifier.check((a,), fresh) and verifier.sealed, "missing observation recovered")
        a.fault = None
        control(user, pf, gate, False, "ng_vm_sealed")
        require(not verifier.check((a, b), fresh) and verifier.sealed, "partial pair recovered")
        control(user, pf, fresh, False, "ng_vm_tcp4")
        control(user, pf, gate, True, "ng_vm_sealed", ordinary=True)
        require(verifier.check((a, a), fresh) and not verifier.sealed, "fresh pair missing")
        control(user, pf, gate, False, "ng_vm_tcp4")
        control(user, pf, fresh, True, "ng_vm_gate")
        require(not a.completed and not b.completed and len(a.events) == 11 and len(b.events) == 2
                and all(tag == "trace" for _, _, tag in a.events + b.events), "unexpected receiver counts")
        print("PASS real PF sealed the local listener on a B trace, refused missing and split A/B pairs, "
              "two fresh A sessions armed only a new local listener; neither origin received business", flush=True)
