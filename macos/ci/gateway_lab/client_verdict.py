"""Exercise the real guest PF transition from the same TLS verifier as the CLI.

Only the fixed localhost listener can ever be armed. A diagnostic response
cannot grant external forwarding or authorize TLS for any other connection.
"""
from pathlib import Path
import socket
import tempfile

from channel import Denied, Receiver, fixture_tls
from client_fence import LOOP, control, guest, require
from client_session import ClientGroup, ClientScope


class LocalAdmission:
    def __init__(self, replace, tls):
        self._replace = replace
        self._group = ClientGroup(LOOP)
        self._scope = ClientScope(self._group, tls, self._dial)
        self._destination = iter(())
        self.sealed = False

    def _dial(self):
        return socket.create_connection(next(self._destination).address, timeout=2)

    def check(self, sites, gate):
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
            self._replace(gate)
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
