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
    # Field order, FD markers and repeated references are lsof-version
    # dependent. Check every process and network name, including duplicates.
    pids = [line for line in lines if line.startswith("p")]
    names = [line for line in lines if line.startswith("n")]
    pid_ok = set(pids) == {"p" + str(owner or os.getpid())}
    endpoint_ok = set(names) == {"n127.0.0.1:" + str(port)}
    print("OBS LISTEN active/worker/rc/pids/names/owner/endpoint/warnings", active, bool(owner),
          result.returncode, len(pids), len(names), pid_ok, endpoint_ok, bool(result.stderr), flush=True)
    if active:
        require(result.returncode == 0 and not result.stderr and pid_ok and endpoint_ok, "ambiguous live listener")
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
