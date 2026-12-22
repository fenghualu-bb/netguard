"""Prove privileged loopback ownership separately from the same-user fixture.

One short-lived, guest-only receiver. No system changes, address lookup, real
proxy, other user's process data, accounts, application bytes or service setup.
"""
import os
from pathlib import Path
import select
import socket
import subprocess
import sys

from netguard import tunnel
from netguard.launch_gate import Refused


SERVICE = """
import os, socket, sys
if os.geteuid() != 0 or sys.platform != 'darwin':
    sys.exit(90)
with socket.socket() as server:
    server.bind(('127.0.0.1', 0))
    server.listen(1)
    server.settimeout(8)
    print(os.getpid(), server.getsockname()[1], flush=True)
    with server.accept()[0] as conn:
        conn.settimeout(12)
        print('accepted', flush=True)
        if conn.recv(1) != b'':
            sys.exit(91)
"""


def verify_service(case):
    case.assertTrue(sys.platform == "darwin" and os.geteuid() != 0 and
                    os.environ.get("GITHUB_ACTIONS") == "true" and
                    os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and
                    os.environ.get("GITHUB_REPOSITORY") == "fenghualu-bb/netguard" and
                    os.environ.get("GITHUB_EVENT_NAME") == "push" and
                    os.environ.get("GITHUB_REF") == "refs/heads/codex/single-egress-independent-20261222" and
                    not Path("/Library/NetGuard").exists())
    command = ["/usr/bin/sudo", "-n", "/usr/bin/python3", "-IB", "-c", SERVICE]
    with subprocess.Popen(command, cwd="/", env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as service:
        case.assertTrue(select.select([service.stdout], [], [], 12)[0])
        pid, port = map(int, service.stdout.readline(48).split())
        case.assertTrue(pid > 1 and pid != os.getpid() and 1024 < port < 65536)
        with socket.create_connection((tunnel.LOCAL, port), timeout=3) as client:
            case.assertTrue(select.select([service.stdout], [], [], 6)[0])
            case.assertTrue(service.stdout.readline(24) == b"accepted\n")
            with case.assertRaises(Refused):
                tunnel.confirm_peer(client, os.getpid())
            try:
                tunnel.confirm_peer(client, pid)
            except Refused:
                print("LIMIT no unprivileged attribution for root test receiver, no CONNECT sent", flush=True)
                raise
        case.assertEqual(service.wait(timeout=4), 0)
    print("PASS unprivileged client proved exact root receiver and rejected own PID with zero bytes sent", flush=True)
