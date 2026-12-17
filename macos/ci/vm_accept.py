"""Interactive test for a clean macOS guest with the notarized FlowGuard bundle.

No installer, activation API, proxy change, pf rule or network-service change.
Never infer a drop from timeout, process exit, or a preference bit alone.
"""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cli_peer import check_socket_owner, client, require  # noqa: E402

HOST = Path("/Applications/NetGuard FlowGuard.app")
ID = "com.netguard.flowguard"
PROVIDER = ID + ".filter"
EXTENSION = PROVIDER + ".systemextension"
EXE = "Contents/MacOS/NetGuardFilter"
PROVIDER_PATH = HOST / "Contents/Library/SystemExtensions" / EXTENSION
CLI_DIGEST = "a9d237949db816a0b7afd88a9a8e1df36b3a597a30f5a41d1c0539eb180a3450"
TEAM = "Q6L2SF6YDW"


def read_command(*args):
    return subprocess.run(args, timeout=20, check=True, capture_output=True, text=True).stdout


def is_guest():
    if sys.platform != "darwin" or os.geteuid() == 0:
        return False
    for key, expected in [("kern.hv_vmm_present", "1"), ("hw.model", "VirtualMac")]:
        try:
            value = read_command("/usr/sbin/sysctl", "-n", key).strip()
        except subprocess.CalledProcessError:
            continue
        if (key == "kern.hv_vmm_present" and value == expected) or (key == "hw.model" and value.startswith(expected)):
            return True
    return False


def clean_guest():
    require(is_guest(), "Refusing to run outside an identified macOS VM, or as root")
    require(not os.path.lexists("/Library/NetGuard"), "Use a clean VM without NetGuard or its enforcer")


def signed(bundle, identifier, team):
    require(re.fullmatch("[A-Z0-9]{10}", team), "Bad Team ID")
    rule = ('anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and '
            'certificate leaf[field.1.2.840.113635.100.6.1.13] exists and '
            'certificate leaf[subject.OU] = "%s" and identifier "%s"' % (team, identifier))
    read_command("/usr/bin/codesign", "--verify", "--strict", "-R=" + rule, str(bundle))


def digest(file):
    h = hashlib.sha256()
    with file.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def matching_event(row, pid, port, start, end):
    if not isinstance(row, dict):
        return False
    if (row.get("subsystem") != PROVIDER or row.get("category") != "VMTest" or
            row.get("eventMessage") != "NG_VM_DROP pid=%d port=%d" % (pid, port)):
        return False
    path = row.get("processImagePath")
    if not isinstance(path, str) or not re.fullmatch(
            r"/Library/SystemExtensions/[A-Fa-f0-9-]{36}/" + re.escape(EXTENSION + "/" + EXE), path):
        return False
    try:
        stamp = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S.%f%z").timestamp()
    except (ValueError, TypeError, KeyError):
        return False
    return start <= stamp <= end


def check_drop(pid, port, start, end, team):
    query = 'subsystem == "%s" AND category == "VMTest" AND process == "NetGuardFilter"' % PROVIDER
    lines = read_command("/usr/bin/log", "show", "--last", "45s", "--style", "ndjson", "--predicate", query)
    for line in lines.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if matching_event(row, pid, port, start, end):
            live = Path(row["processImagePath"])
            signed(live.parents[2], PROVIDER, team)
            require(digest(live) == digest(PROVIDER_PATH / EXE), "Different provider build")
            return
    raise RuntimeError("No matching provider verdict. A timeout or crash is not proof of filtering")


def exercise(port, binary, blocked, team):
    clean_guest()
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        port = listener.getsockname()[1]
        listener.listen()
        start = time.time()
        peer = client(binary, Path(tmp), port)
        try:
            readable = bool(select.select([listener], [], [], 10 if blocked else 20)[0])
            if blocked:
                require(not readable, "Claude connected during deny test")
                check_drop(peer.pid, port, start, time.time(), team)
                require(not select.select([listener], [], [], 0)[0], "Late connection while checking logs")
            else:
                require(readable, "Expected loopback connection did not arrive")
                conn, addr = listener.accept()
                with conn:
                    conn.settimeout(5)
                    check_socket_owner(addr, peer.pid, port)
                    request = conn.recv(4096)
                    expected = b"POST /v1/messages" if binary else b"GET /control "
                    require(request.startswith(expected), "Wrong client request")
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        finally:
            if peer.poll() is None:
                peer.terminate()
                try:
                    peer.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    peer.kill()
                    peer.wait(timeout=3)
        if blocked:
            require(not select.select([listener], [], [], 0)[0], "Unexpected queued connection")
    return port


def main():
    clean_guest()
    require(len(sys.argv) == 3, "Expected the signing Team ID and path to verified arm64 Claude Code 2.1.322")
    team, cli = sys.argv[1], Path(sys.argv[2]).resolve(strict=True)
    require(digest(cli) == CLI_DIGEST, "CLI digest mismatch")
    signed(cli, "com.anthropic.claude-code", TEAM)
    signed(HOST, ID, team)
    signed(PROVIDER_PATH, PROVIDER, team)
    read_command("/usr/bin/xcrun", "stapler", "validate", str(HOST))
    require(sys.stdin.isatty(), "Run in the VM's interactive terminal")
    input("请确认虚拟机快照已保存，扩展尚未启用。回车后检查基线。")
    port = exercise(0, cli, False, team)
    exercise(port, None, False, team)
    print("PASS before activation: CLI and control connected")
    input("在虚拟机中点击「隔离验收」，按系统提示批准并检查状态。完成后回车。")
    try:
        exercise(port, None, False, team)
        exercise(port, cli, True, team)
        exercise(port, None, False, team)
        print("PASS guest filter drop: signed provider verdict, zero TCP accepts, both controls connected")
    finally:
        print("请在虚拟机中点击「移除扩展」，如有必要还原虚拟机快照。")
    input("移除完成后回车，检查恢复。")
    exercise(port, cli, False, team)
    exercise(port, None, False, team)
    print("PASS after removal: CLI and control reconnected. Scope: native CLI, IPv4 loopback TCP only.")


if __name__ == "__main__":
    main()
