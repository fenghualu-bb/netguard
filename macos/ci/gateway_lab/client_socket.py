"""Unprivileged macOS guest. Compare exact loopback peers before/after accept.

Report only field categories for the two fixture endpoints, never command
output, process names, PIDs, addresses or ports. No connection leaves lo0.
"""
import os
import socket
import subprocess
import sys

from client_fence import LOOP, ROLE, guest, require
from desktop_guard import listener
from netguard import tunnel, util
from netguard.launch_gate import Refused

HEADERS = frozenset(("Proto Recv-Q Send-Q Local Foreign Address (state) State rxbytes txbytes "
                     "rhiwat shiwat pid process:pid epid eprocess:epid process eprocess "
                     "PID Process flags options rtime").split())


def stats(link, stage):
    local, remote = link.getsockname()[1], link.getpeername()[1]
    a = {LOOP + sep + str(remote) for sep in (".", ":")}
    b = {LOOP + sep + str(local) for sep in (".", ":")}
    result = util.run(["/usr/sbin/netstat", "-anv", "-p", "tcp"], timeout=2)
    require(result.returncode == 0, "cannot read socket inventory")
    pid = str(os.getpid())

    def shape(field):
        if field in ("tcp4", "tcp46", "ESTABLISHED"):
            return field
        if field in a or field in b:
            return ("server" if field in a else "client") + (":" if ":" in field else ".")
        if field == pid or field.endswith(":" + pid):
            return "self" if field == pid else "name:self"
        if field.isdigit():
            return "number"
        if ":" in field and field.rsplit(":", 1)[1].isdigit():
            return "name:number"
        return "other"

    header = []
    rows = []
    for line in result.stdout.splitlines():
        row = line.split()
        if row[:1] == ["Proto"] or ("Recv-Q" in row and "Send-Q" in row):
            header = [k if k in HEADERS else "?" for k in row[:24]]
        elif [k in a for k in row if k in a or k in b] == [True, False]:
            rows.append([shape(k) for k in row[:24]])
    print("OBS fixture socket", stage, "owner", tunnel.owner(result.stdout, remote, local) == os.getpid(),
          "schema", header, "rows", rows[:2], flush=True)


def verify(user):
    require(ROLE == "fence-probe" and guest() == user and os.getuid() == user.pw_uid != 0
            and len(sys.argv) == 1, "unprivileged probe guest required")
    with listener() as gate, socket.create_connection(gate.getsockname(), timeout=2) as sender:
        stats(sender, "pending")
        with gate.accept()[0] as receiver:
            require(receiver.getpeername() == sender.getsockname(), "wrong loopback peer")
            sender.sendall(b"X")
            require(receiver.recv(1) == b"X", "missing control")
            stats(sender, "accepted")
            remote, local = gate.getsockname()[1], sender.getsockname()[1]
            fields = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(os.getpid()),
                                     "-iTCP", "-sTCP:ESTABLISHED", "-Fpn"],
                                    timeout=4, text=True, capture_output=True, check=True).stdout.splitlines()
            require([f for f in fields if f.startswith("p")] == ["p%d" % os.getpid()]
                    and all(fields.count("n%s:%d->%s:%d" % (LOOP, a, LOOP, b)) == 1
                            for a, b in [(remote, local), (local, remote)]), "descriptor proof missing")
            print("PASS both loopback descriptors independently attributed", flush=True)
            for sock in (sender, receiver):
                tunnel.confirm_peer(sock, os.getpid())
                try:
                    tunnel.confirm_peer(sock, os.getppid())
                except Refused:
                    continue
                require(False, "wrong peer accepted")
    print("PASS guest owner in both directions, wrong owner refused", flush=True)
