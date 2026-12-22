"""Observe listener withdrawal directly, without inferring a block from a timeout."""
import contextlib
import errno
import os
import socket
import subprocess

from client_fence import require


def listing(port, active, *, owner=None):
    who = ["-p", str(owner)] if owner else []
    result = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", *who, "-iTCP:" + str(port),
                             "-sTCP:LISTEN", "-Fpn"], capture_output=True, text=True, timeout=6)
    lines = result.stdout.splitlines()
    expected = ["p" + str(owner or os.getpid()), "n127.0.0.1:" + str(port)]
    if active:
        require(result.returncode == 0 and not result.stderr and lines == expected, "ambiguous live listener")
    else:
        require(result.returncode == 1 and not lines and not result.stderr, "listener still present")


@contextlib.contextmanager
def unplug(gate, canary):
    """Keep the old address reserved but unlistened. Check a sibling too."""
    addr = gate.getsockname()
    port, other = addr[1], canary.getsockname()[1]
    listing(port, True)
    listing(other, True)
    gate.close()
    with socket.socket() as reserve:
        reserve.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        reserve.bind(addr)
        require(reserve.getsockname() == addr, "invalid offline reservation")
        listing(port, False)
        listing(other, True)
        with socket.socket() as probe:
            probe.settimeout(2)
            rc = probe.connect_ex(addr)
            print("OBS kernel LISTEN 1 to 0, accept disabled, sibling still listening, control result",
                  errno.errorcode.get(rc, rc), flush=True)
            # Darwin may silently drop SYNs to a bound, non-listening port.
            # This probe never counts as a firewall hit. A successful
            # handshake or unexplained failure invalidates the experiment.
            require(rc in (errno.ECONNREFUSED, errno.ECONNRESET, errno.EAGAIN, errno.ETIMEDOUT),
                    "unexpected control result during outage")
        yield
        listing(port, False)
        listing(other, True)
        require(reserve.getsockname() == addr, "old reservation changed")
