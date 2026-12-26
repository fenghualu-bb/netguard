"""Last check before continuing a stopped app. PF state removal does not
close application descriptors, including localhost CONNECT tunnels.

Darwin's public libproc ABI is fixed-width on x86_64 and arm64. Read only
the socket type, state and queue sizes. Never record peers or payloads.
"""
import ctypes
import errno
import signal
import struct
import time

from . import freeze, procs


class Error(RuntimeError):
    pass


# <sys/proc_info.h>. ci/held_sockets_vm.py asserts these offsets using the SDK.
PROC_PIDLISTFDS = 1
PROX_FDTYPE_SOCKET = 2
PROC_PIDFDSOCKETINFO = 3
FD = struct.Struct("=iI")
SOCKET_SIZE = 792
AF_UNIX, AF_INET, AF_INET6 = 1, 2, 30
SOCK_STREAM, SOCK_DGRAM = 1, 2
IPPROTO_TCP, IPPROTO_UDP = 6, 17
SOCKINFO_IN, SOCKINFO_TCP = 1, 2
CLOSED, LISTEN = 0, 1
CONNECTED, CONNECTING = 2, 4
CANTSENDMORE, DISCONNECTED = 0x10, 0x2000
HELPER = "/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"


def _require(test):
    if not test:
        raise Error("无法确认原会话已断开旧连接")


def _active(data):
    """FIN from the peer (CLOSE_WAIT) alone does not prevent another write."""
    _require(len(data) == SOCKET_SIZE)
    kind, proto, family = struct.unpack_from("=iii", data, 176)
    _require(family > 0)
    if family not in (AF_INET, AF_INET6):
        # AF_UNIX and Darwin system IPC are not Internet connections.
        return False
    flags, pending, incomplete = struct.unpack_from("=HHH", data, 192)
    queued, = struct.unpack_from("=I", data, 232)
    variant, = struct.unpack_from("=i", data, 256)
    if queued or pending or incomplete or flags & CONNECTING:
        return True
    if flags & DISCONNECTED and flags & CANTSENDMORE:
        return False
    if kind == SOCK_STREAM and proto == IPPROTO_TCP and variant == SOCKINFO_TCP:
        state, = struct.unpack_from("=i", data, 344)
        return state not in (CLOSED, LISTEN) or bool(flags & CONNECTED)
    if kind == SOCK_DGRAM and proto == IPPROTO_UDP and variant == SOCKINFO_IN:
        remote_port, = struct.unpack_from("=i", data, 264)
        return bool(remote_port or flags & CONNECTED)
    return True


def _sockets(pid):
    lib = procs._libproc()
    lib.proc_pidfdinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    lib.proc_pidfdinfo.restype = ctypes.c_int
    # The process is stopped. Use a spare slot to distinguish truncation.
    capacity = 128
    while True:
        _require(capacity <= 65536)
        buf = ctypes.create_string_buffer(capacity * FD.size)
        ctypes.set_errno(0)
        size = lib.proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf, len(buf))
        _require(0 <= size <= len(buf) and size % FD.size == 0 and (size or not ctypes.get_errno()))
        if size < len(buf):
            break
        capacity *= 2
    result = ctypes.create_string_buffer(SOCKET_SIZE)
    for fd, kind in FD.iter_unpack(buf.raw[:size]):
        _require(fd >= 0)
        if kind == PROX_FDTYPE_SOCKET:
            _require(lib.proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, result, len(result)) == SOCKET_SIZE)
            if _active(result.raw):
                return True
    return False


def _worker(row, held, engine):
    """Never use flags alone to single out a process. Require the actual
    paused Desktop parent and the specific helper inside the same bundle.
    """
    if row["origin"] != "desktop" or not row["path"].endswith(HELPER):
        return False
    root = row["path"][:-len(HELPER)]
    if root not in engine.roots():
        return False
    fresh = procs.current(row["pid"])
    parent = held.get(fresh["ppid"]) if fresh else None
    if (not parent or parent["path"] != root + "/Contents/MacOS/Claude"
            or parent["origin"] != "desktop" or not procs.stopped_if_same(parent)
            or any(row[key] != parent[key] for key in ("uid", "ruid"))):
        return False
    switches = [v for v in engine.args_of(row["pid"])[1:]
                if v.startswith(("--type=", "--utility-sub-type="))]
    return sorted(switches) == ["--type=utility", "--utility-sub-type=network.mojom.NetworkService"]


def _gone(row):
    # A stopped parent cannot reap its child. Request zombie records
    # (arg=1) so a closed network worker is distinguishable from lost access.
    info = procs._BSDInfo()
    size = procs._libproc().proc_pidinfo(row["pid"], procs.PROC_PIDTBSDINFO, 1,
                                        ctypes.byref(info), ctypes.sizeof(info))
    if size == ctypes.sizeof(info):
        _require(info.pid == row["pid"])
        return info.status == procs.SZOMB or (info.start_tvsec, info.start_tvusec) != row["start"]
    return procs.stopped_if_same(row) is None


def _check(manager):
    held, changing = freeze._read()
    _require(not changing)
    # A controlled CLI relay closes the old endpoint asynchronously. Never
    # extend the grant's lifetime or accept a still-writable half-close.
    until = time.monotonic() + .55
    while True:
        workers = []
        live = False
        for row in held.values():
            stopped = procs.stopped_if_same(row)
            if stopped is None:
                continue
            _require(stopped)
            if _sockets(row["pid"]):
                if _worker(row, held, manager.engine):
                    workers.append(row)
                else:
                    live = True
            _require(procs.stopped_if_same(row))
        if not live:
            break
        _require(time.monotonic() < until)
        time.sleep(.025)

    if not workers:
        return 0
    # Only the disposable network helper may be recycled. Keep the entire
    # identity set in the journal until all terminations are confirmed.
    freeze._save(held, changing=True)
    count = 0
    for row in workers:
        _require(procs.stopped_if_same(row) and _worker(row, held, manager.engine))
        result = manager.engine.sender(row, signal.SIGKILL)
        _require(result in (0, errno.ESRCH))
        count += int(result == 0)
    until = time.monotonic() + .15
    while not all(_gone(row) for row in workers):
        _require(time.monotonic() < until)
        time.sleep(.005)
    for row in workers:
        del held[row["pid"]]
    freeze._save(held)
    return count


def prepare(manager):
    """Under the service's session mutex, before publishing a new grant.
    Any error requires the existing hard-isolation fallback, never SIGCONT.
    """
    try:
        if not manager.pending():
            return 0
        with freeze._locked(manager.engine):
            _require(not freeze._maintenance())
            return _check(manager)
    except (freeze.Error, OSError) as exc:
        raise Error("无法确认暂停进程的连接状态，继续隔离") from exc
