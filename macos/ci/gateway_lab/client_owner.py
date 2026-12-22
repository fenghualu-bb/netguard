"""Disposable macOS VM only. Attribute one empty TCP connection in both directions.

The existing guest driver owns the test listener. Its ordinary child connects
only to that listener. No privileged service, endpoint or policy is installed.
These observations never grant permission or change a production decision.
"""
import os
from pathlib import Path
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent.parent)]
from client_fence import LOOP, ROLE, command, guest, identity, require
from netguard import tcp_inventory, tunnel, util
from netguard.launch_gate import Refused
from peer_shape import schema


def inspect(pid, source, target, role):
    """Only report counts, categories and exact matches. Never emit system rows."""
    for label, flags in (("tcp", ["-anv", "-p", "tcp"]), ("inet", ["-anv", "-f", "inet"]),
                         ("active", ["-nv", "-f", "inet"]), ("wide", ["-anvW", "-f", "inet"]),
                         ("all", ["-anv"])):
        result = util.run(["/usr/sbin/netstat"] + flags, timeout=2)
        if result.returncode or result.stderr or not isinstance(result.stdout, str):
            print("OBS inventory", role, label, "unavailable", flush=True)
            continue
        table = result.stdout
        header, rows = schema(table, source, target, pid)
        print("OBS inventory", role, label, "empty", not table, "exact",
              tunnel.owner(table, source, target) == pid, "fields", header, "shape", rows, flush=True)
    files = util.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP",
                      "-sTCP:ESTABLISHED", "-Fpfn"], timeout=2)
    good = files.returncode == 0 and not files.stderr
    match = good and tcp_inventory.descriptor_match(files.stdout, pid, source, target)
    print("OBS descriptor", role, "clean", good, "empty", not files.stdout, "exact", match, flush=True)
    if match:
        require(not tcp_inventory.descriptor_match(files.stdout, pid, target, source),
                "unexpected reverse descriptor")
    return match


def sender():
    user = guest()
    require(ROLE == "fence-probe" and os.getuid() == user.pw_uid != 0 and
            sys.argv[1:] == ["--ordinary"], "guest child only")
    parent = os.getppid()
    port = int(sys.stdin.buffer.readline(8))
    require(parent > 1 and 1024 < port < 65536, "invalid fixture")
    with socket.create_connection((LOOP, port), timeout=3) as client:
        require(sys.stdin.buffer.read(1) == b"A" and os.getppid() == parent, "listener unavailable")
        local = client.getsockname()[1]
        observed = inspect(parent, port, local, "ordinary-to-service")
        try:
            tunnel.confirm_peer(client, parent)
        except Refused:
            print("LIMIT production user lookup rejected receiver, descriptor", observed, flush=True)
        else:
            print("OBS production user lookup confirmed receiver", flush=True)
        try:
            tunnel.confirm_peer(client, os.getpid())
        except Refused:
            pass
        else:
            require(False, "sender accepted itself as receiver")
        require(sys.stdin.buffer.read(1) == b"X" and os.getppid() == parent, "fixture incomplete")
        client.shutdown(socket.SHUT_WR)
        require(client.recv(1) == b"", "unexpected response")


def exercise(user):
    require(ROLE == "fence-probe" and guest() == user and os.getuid() == 0 and
            sys.argv[1:] == ["--fixture"], "clean hosted driver required")
    with socket.socket() as listener:
        listener.bind((LOOP, 0))
        listener.listen(1)
        listener.settimeout(6)
        port = listener.getsockname()[1]
        options = identity(user, user.pw_gid)
        options.update(stdin=subprocess.PIPE, stdout=None)
        cmd = command(user, user.pw_gid, ["/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--ordinary"])
        child = subprocess.Popen(cmd, cwd="/tmp", **options)
        try:
            child.stdin.write(("%d\n" % port).encode("ascii"))
            child.stdin.flush()
            with listener.accept()[0] as conn:
                conn.settimeout(22)
                client_ip, remote = conn.getpeername()
                require(client_ip == LOOP and child.poll() is None, "wrong client")
                child.stdin.write(b"A")
                child.stdin.flush()
                require(inspect(os.getpid(), port, remote, "service-self"), "missing own receiver fd")
                require(inspect(child.pid, remote, port, "service-to-ordinary"), "missing sender fd")
                child.stdin.write(b"X")
                child.stdin.flush()
                require(conn.recv(1) == b"", "unexpected client bytes")
                conn.shutdown(socket.SHUT_WR)
                require(child.wait(timeout=4) == 0, "ordinary control failed")
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=4)
            child.stdin.close()
    print("PASS privileged fixture confirmed both descriptors, wrong peer refused, zero bytes", flush=True)


if __name__ == "__main__":
    sender()
