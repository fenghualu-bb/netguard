"""Last check before continuing a stopped app. PF state removal does not
close application descriptors, including localhost CONNECT tunnels.

Darwin's public libproc ABI is fixed-width on x86_64 and arm64. Read only
the socket state and, only for half-closed TCP, compare endpoints in memory.
Never log peers or payloads.
"""
from collections import Counter
import ctypes
import errno
import signal
import socket
import struct
import time

from . import freeze, pfrules, procs


class Error(RuntimeError):
    pass


# These codes describe a stalled read or real socket, never a permission.
# They contain no address, executable name, arguments or descriptor number.
WAIT = {"cli": "Claude Code 的旧连接仍在",
        "desktop": "桌面会话的旧连接仍在",
        "mixed": "桌面版和 Claude Code 的旧连接仍在",
        "unreadable": "暂时无法读全旧连接状态",
        "worker": "正在确认网络辅助进程已退出",
        "busy": "正在核对暂停记录",
        "resume": "系统尚未确认恢复，已重新暂停"}


ROLES = {"main": "桌面主程序", "cli": "独立 Code", "helper": "桌面助手",
         "embedded": "内置 Code", "child": "子进程", "updater": "更新助手"}
CHANNELS = {"tcp": "TCP", "half": "半关闭 TCP", "udp": "UDP", "queue": "待处理连接",
            "other": "未分类连接", "unknown": "状态待读取", "worker": "等待退出"}


def summary(blockers):
    # One representative reason per process, not a count of descriptors.
    labels = Counter((ROLES.get(r.get("role"), "子进程"), CHANNELS.get(why, "旧连接"))
                     for r, why in blockers)
    return "、".join("%s · %s ×%d" % (*pair, n) for pair, n in sorted(labels.items()))


class Waiting(Error, freeze.Error):
    """The entire journal is still safely stopped, but not ready to resume."""

    def __init__(self, code, blockers=()):
        self.code = code
        self.half_closed = any(why == "half" for _, why in blockers)
        self.summary = summary(blockers)
        from .session_actions import block_key
        self.members = [block_key(r) for r, _ in blockers if r.get("family")]
        super().__init__(WAIT[code])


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


def _reason(data):
    # Classification for display only. No peer IP, fd, or payload leaves libproc.
    kind, proto = struct.unpack_from("=ii", data, 176)
    _, pending, incomplete = struct.unpack_from("=HHH", data, 192)
    if pending or incomplete:
        return "queue"
    if kind == SOCK_STREAM and proto == IPPROTO_TCP:
        return "half" if struct.unpack_from("=i", data, 344)[0] == 5 else "tcp"
    return "udp" if kind == SOCK_DGRAM and proto == IPPROTO_UDP else "other"


def half_tuple(data):
    """A candidate only. A FIN does not disable writes (RFC 9293 §3.6.1)."""
    if (len(data) != SOCKET_SIZE
            or struct.unpack_from("=iii", data, 176) != (SOCK_STREAM, IPPROTO_TCP, AF_INET)
            or struct.unpack_from("=i", data, 256)[0] != SOCKINFO_TCP
            or data[288] != 1 or struct.unpack_from("=i", data, 344)[0] != 5):
        return None
    flags, pending, incomplete = struct.unpack_from("=HHH", data, 192)
    # Only ISCONNECTED + CANTRCVMORE, optionally PRIV / NBIO / ASYNC.
    if flags & ~0x380 != 0x22 or pending or incomplete or struct.unpack_from("=I", data, 232)[0]:
        return None
    remote, local = struct.unpack_from("=II", data, 264)
    if not (0 < local <= 65535 and 0 < remote <= 65535):
        return None
    return (socket.inet_ntoa(data[324:328]), socket.ntohs(local),
            socket.inet_ntoa(data[308:312]), socket.ntohs(remote))


class _Half(str):
    """Preserve the original wait code. Only a full FD scan can attach rows."""
    def __new__(cls, rows):
        value = super().__new__(cls, "half")
        value.rows = frozenset(rows)
        return value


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
    halves = set()
    for fd, kind in FD.iter_unpack(buf.raw[:size]):
        _require(fd >= 0)
        if kind == PROX_FDTYPE_SOCKET:
            _require(lib.proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, result, len(result)) == SOCKET_SIZE)
            data = result.raw
            if _active(data):
                key = half_tuple(data)
                if not key:
                    return _reason(data)
                halves.add(key)
                if len(halves) > pfrules.MAX_RETIRED:
                    return "half"
    return _Half(halves) if halves else False


class Retirement:
    """Ephemeral, one handoff only. Never stored in a grant or a journal."""
    def __init__(self, state):
        self.targets = frozenset(state.get("iso_addresses", ()))
        self.candidates = {}
        self.covered = None

    def accept(self, row, active):
        from .session_actions import block_key
        if not isinstance(active, _Half) or not active.rows or not row.get("family"):
            return False
        key = block_key(row)
        if self.covered is not None:
            return all((key, item) in self.covered for item in active.rows)
        if any(dst not in self.targets or src in self.targets or sport <= 1024 or dport != 443
               for src, sport, dst, dport in active.rows):
            return False
        try:
            pfrules.retired_rows(list(active.rows))
        except pfrules.PFError:
            return False
        self.candidates[key] = (row, active)
        return True

    def confirm(self, svc, state, queues):
        """Under isolation, corroborate libproc with netstat and the actual utun."""
        from . import sealed
        pairs = frozenset((key, item) for key, (_, active) in self.candidates.items()
                          for item in active.rows)
        if pairs:
            try:
                rows = set(pfrules.retired_rows(queues))
                expected = {item for _, item in pairs}
                sources = {dst: sealed._source(svc.probes, svc.cfg, state, dst)
                           for dst in {item[2] for item in expected}}
                missing = {item for item in expected if item not in rows or sources[item[2]] != item[0]}
            except Exception:
                raise Waiting("unreadable") from None
            if missing:
                blockers = [(row, active) for row, active in self.candidates.values() if active.rows & missing]
                origins = {row["origin"] for row, _ in blockers}
                raise Waiting(next(iter(origins)) if len(origins) == 1 else "mixed", blockers)
        self.covered = pairs

    def installed(self, svc, state):
        if self.covered is None:
            return False
        if self.covered:
            try:
                rules = state.get("retired_tcp", [])
                rows = set(pfrules.retired_rows(rules))
                actual = svc.pf.anchor_rules()
                pfrules.verify_retired(actual, rules)
                return (pfrules.fingerprint(actual) == state.get("rules_fp")
                        and all(item in rows for _, item in self.covered))
            except Exception:
                return False
        return True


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


def departed(row):
    # During a SIGKILL the kernel can briefly expose neither the live
    # process nor its zombie. EAGAIN never proves that the target exited.
    try:
        return _gone(row)
    except OSError as exc:
        if exc.errno != errno.EAGAIN:
            raise
        return False


def _inspect(held, engine, blockers=None, retirement=None):
    """A socket failure can delay recovery only with verified ownership and stops."""
    workers, live = [], set()
    if blockers is None:
        blockers = []
    unreadable = False
    if retirement is not None:
        retirement.candidates.clear()
    for row in held.values():
        stopped = procs.held_if_same(row)
        if stopped is None:
            continue
        _require(stopped)
        try:
            active = _sockets(row["pid"])
            worker = active and _worker(row, held, engine)
        except (Error, OSError):
            active, worker = "unknown", False
        after = procs.held_if_same(row)
        if after is None:
            continue  # kernel confirmed exit, including during an fd read
        _require(after)
        if worker:
            workers.append(row)
        elif active and not (retirement is not None and retirement.accept(row, active)):
            blockers.append((row, active))
            unreadable |= active == "unknown"
            live.add(row["origin"])
    reason = ("unreadable" if unreadable else "mixed" if len(live) > 1
              else next(iter(live), None))
    return workers, reason


def before_release(manager, seconds=2.0, *, retirement=None):
    """Read-only, while *both* PF isolation and the original lock still apply.

    CLI and watch can be different processes. Drop the journal lock between
    reads so the watchdog can keep enforcing the stop. Never signal here.
    The sampler checks every descriptor again before publishing a TUN grant.
    """
    def snapshot():
        with freeze._locked(manager.engine):
            _require(not freeze._maintenance())
            held, changing = freeze._read()
            _require(not changing)
            return held

    until = time.monotonic() + seconds
    while manager.pending():
        held = snapshot()
        # A separate daemon may need the journal every 250 ms. Never hold
        # it across libproc I/O. If the cohort changed, discard the result.
        blockers = []
        _, reason = _inspect(held, manager.engine, blockers, retirement)
        if held != snapshot():
            blockers, reason = [], "unreadable"
        if not reason:
            return
        if time.monotonic() >= until:
            raise Waiting(reason, blockers)
        time.sleep(.10)


def _check(manager, retirement):
    held, changing = freeze._read()
    _require(not changing)
    # The longer, read-only wait runs outside the journal lock. Never
    # monopolize that lock while a controller or the watchdog needs it.
    blockers = []
    workers, reason = _inspect(held, manager.engine, blockers, retirement)
    if reason:
        time.sleep(.025)  # allow an asynchronous relay reset; re-read every identity
        blockers = []
        workers, reason = _inspect(held, manager.engine, blockers, retirement)
        if reason:
            raise Waiting(reason, blockers)
    if not workers:
        return 0
    # Only the disposable network helper may be recycled. Keep the entire
    # identity set in the journal until all terminations are confirmed.
    freeze._save(held, changing=True)
    count = 0
    for row in workers:
        stopped = procs.held_if_same(row)
        if stopped is None:
            continue
        _require(stopped and _worker(row, held, manager.engine))
        result = manager.engine.sender(row, signal.SIGKILL)
        _require(result in (0, errno.ESRCH))
        count += int(result == 0)
    until = time.monotonic() + .15
    while not all(departed(row) for row in workers):
        if time.monotonic() >= until:
            remaining = []
            for row in workers:
                if departed(row):
                    held.pop(row["pid"], None)
                else:
                    _require(procs.stopped_if_same(row))
                    remaining.append((row, "worker"))
            freeze._save(held)
            raise Waiting("worker", remaining)
        time.sleep(.005)
    for row in workers:
        del held[row["pid"]]
    freeze._save(held)
    return count


def prepare(manager, *, retirement=None):
    """Under the service's session mutex, before publishing a new grant.
    A verified stop can wait under isolation. Never SIGCONT on an error.
    """
    try:
        if not manager.pending():
            return 0
        with freeze._locked(manager.engine):
            _require(not freeze._maintenance())
            return _check(manager, retirement)
    except Waiting:
        raise
    except freeze.Busy:
        raise Waiting("busy") from None
    except (freeze.Error, OSError) as exc:
        raise Error("无法确认暂停进程的连接状态，继续隔离") from exc
