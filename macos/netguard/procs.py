"""The process table read straight from the kernel (libproc), without starting `ps`.

Each row carries the executable path as the kernel reports it (proc_pidpath), which a
process cannot fake through argv[0], plus the parent pid and the start time. pid + start
time identify a process even if its pid is later reused. Reading ~700 processes costs a
few milliseconds, versus ~25 ms of CPU for every `ps -axww` it replaces.

Rows are dicts compatible with the old `ps` parser: pid, uid (effective), gid (real
group), comm (= path), plus ppid, path, start.
"""
import ctypes
import errno
import os
import signal
import sys
import time

from . import paths, util

PROC_PIDTBSDINFO = 3
SRUN = 2
SSTOP = 4          # sys/proc.h
SZOMB = 5
PROC_FLAG_TRACED = 2   # sys/proc_info.h
PROC_FLAG_INEXIT = 4
EXIT_SAMPLES = 21
CTL_KERN = 1
KERN_PROCARGS2 = 49
PATH_MAX = 4096


class _BSDInfo(ctypes.Structure):
    # struct proc_bsdinfo, <sys/proc_info.h>; 136 bytes on every macOS since 10.5.
    _fields_ = [
        ("flags", ctypes.c_uint32), ("status", ctypes.c_uint32), ("xstatus", ctypes.c_uint32),
        ("pid", ctypes.c_uint32), ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32), ("gid", ctypes.c_uint32),
        ("ruid", ctypes.c_uint32), ("rgid", ctypes.c_uint32),
        ("svuid", ctypes.c_uint32), ("svgid", ctypes.c_uint32), ("rfu_1", ctypes.c_uint32),
        ("comm", ctypes.c_char * 16), ("name", ctypes.c_char * 32),
        ("nfiles", ctypes.c_uint32), ("pgid", ctypes.c_uint32), ("pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32), ("e_tpgid", ctypes.c_uint32), ("nice", ctypes.c_int32),
        ("start_tvsec", ctypes.c_uint64), ("start_tvusec", ctypes.c_uint64),
    ]


class _ShortInfo(ctypes.Structure):
    # struct proc_bsdshortinfo (64 bytes): readable for every process even without root,
    # but without the start time.
    _fields_ = [
        ("pid", ctypes.c_uint32), ("ppid", ctypes.c_uint32), ("pgid", ctypes.c_uint32),
        ("status", ctypes.c_uint32), ("comm", ctypes.c_char * 16), ("flags", ctypes.c_uint32),
        ("uid", ctypes.c_uint32), ("gid", ctypes.c_uint32), ("ruid", ctypes.c_uint32),
        ("rgid", ctypes.c_uint32), ("svuid", ctypes.c_uint32), ("svgid", ctypes.c_uint32),
        ("rfu", ctypes.c_uint32),
    ]


PROC_PIDT_SHORTBSDINFO = 13
_lib = None


def _libproc():
    global _lib
    if _lib is None:
        if sys.platform != "darwin":
            raise OSError("libproc is macOS only")
        lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        lib.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.proc_listallpids.restype = ctypes.c_int
        lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
        lib.proc_pidinfo.restype = ctypes.c_int
        lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        lib.proc_pidpath.restype = ctypes.c_int
        _lib = lib
    return _lib


def available():
    try:
        _libproc()
        return ctypes.sizeof(_BSDInfo) == 136 and ctypes.sizeof(_ShortInfo) == 64
    except OSError:
        return False


def current(pid, *, with_status=False):
    """One process, or None if it is gone, a zombie or unreadable.

    The full record (with start time) is readable for every process as root (the daemon) and
    for one's own processes otherwise; other processes fall back to the short record.
    """
    lib = _libproc()
    pid = int(pid)
    info = _BSDInfo()
    if lib.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(info), ctypes.sizeof(info)) == ctypes.sizeof(info):
        start = (int(info.start_tvsec), int(info.start_tvusec))
    else:
        info = _ShortInfo()
        if lib.proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, ctypes.byref(info),
                            ctypes.sizeof(info)) != ctypes.sizeof(info):
            return None
        start = None
    if info.status == SZOMB or (with_status and (start is None or info.flags & PROC_FLAG_INEXIT)):
        # The short record cannot establish identity, and a dying helper
        # may no longer expose its path. The signal path independently
        # proves death or fails closed. Inventory semantics stay unchanged.
        return None
    buf = ctypes.create_string_buffer(PATH_MAX)
    if lib.proc_pidpath(pid, buf, PATH_MAX) <= 0:
        return None
    path = buf.value.decode("utf-8", "surrogateescape")
    row = {"pid": int(info.pid), "ppid": int(info.ppid), "uid": int(info.uid), "ruid": int(info.ruid),
           "gid": int(info.rgid), "start": start, "path": path, "comm": path}
    if with_status:
        # Only stability checks need this volatile part of the kernel record.
        row.update(stopped=info.status == SSTOP, traced=bool(info.flags & PROC_FLAG_TRACED))
    return row


def _list_pids():
    lib = _libproc()
    capacity = max(lib.proc_listallpids(None, 0), 0) + 1024
    while True:
        buf = (ctypes.c_int * capacity)()
        count = lib.proc_listallpids(buf, ctypes.sizeof(buf))
        if count < 0:
            raise OSError(ctypes.get_errno(), "proc_listallpids failed")
        if count < capacity:
            return [buf[i] for i in range(count) if buf[i] > 0]
        capacity *= 2


def snapshot():
    rows = []
    for pid in _list_pids():
        row = current(pid)
        if row is not None:
            rows.append(row)
    return rows


def arguments(pid):
    """argv of a process (KERN_PROCARGS2). Other users' processes need root; [] if unreadable."""
    libc = ctypes.CDLL(None, use_errno=True)
    mib = (ctypes.c_int * 3)(CTL_KERN, KERN_PROCARGS2, int(pid))
    size = ctypes.c_size_t(1024 * 1024)
    buf = ctypes.create_string_buffer(size.value)
    if libc.sysctl(mib, 3, buf, ctypes.byref(size), None, ctypes.c_size_t(0)) != 0 or size.value < 4:
        return []
    raw = buf.raw[:size.value]
    argc = int.from_bytes(raw[:4], sys.byteorder)
    if not 0 < argc < 8192:
        return []
    index = raw.find(b"\0", 4)  # skip the saved executable path
    if index < 0:
        return []
    while index < len(raw) and raw[index] == 0:
        index += 1
    args = []
    for _ in range(argc):
        end = raw.find(b"\0", index)
        if end < 0:
            break
        args.append(raw[index:end].decode("utf-8", "surrogateescape"))
        index = end + 1
    return args


def ps_snapshot(runner=util.run):
    """Fallback for hosts without libproc: same rows from `ps` (no start time)."""
    out = runner([paths.PS, "-axww", "-o", "pid=,ppid=,uid=,rgid=,comm="]).stdout
    rows = []
    for line in (out or "").splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 5 or not parts[0].isdigit():
            continue
        try:
            pid, ppid, uid, gid = (int(x) for x in parts[:4])
        except ValueError:
            continue
        rows.append({"pid": pid, "ppid": ppid, "uid": uid, "ruid": uid, "gid": gid, "start": None,
                     "path": parts[4].strip(), "comm": parts[4].strip()})
    return rows


def _signal_identity(row):
    """A short kernel record or a ps fallback is inventory only."""
    start, path = row.get("start"), row.get("path")
    return (type(row.get("pid")) is int and isinstance(start, tuple) and len(start) == 2
            and all(type(value) is int for value in start)
            and start[0] > 0 and 0 <= start[1] < 1_000_000
            and all(type(row.get(k)) is int and row[k] >= 0 for k in ("uid", "ruid"))
            and isinstance(path, str) and os.path.isabs(path) and "\0" not in path)


def _same_zombie(row, *, was_running=False):
    # A stopped parent cannot reap a dead helper. kill(pid, 0) may still
    # succeed, and normal libproc lookups omit zombies. Ask for them explicitly.
    info = _BSDInfo()
    try:
        lib = _libproc()
        # XNU kern_sig.c sets SRUN for SIGKILL even on a frozen task,
        # before the exit flag and zombie become visible. A real external
        # CONT must still fail: never sleep on an unexpected live record.
        # Only an irrevocable exit can be followed through the normal
        # bounded wait. A second stop does not undo an observed wake.
        until = time.monotonic() + .001 if was_running else 0
        final_read = False
        reads = attempt = 0
        while attempt < EXIT_SAMPLES:
            size = lib.proc_pidinfo(row["pid"], PROC_PIDTBSDINFO, 1,
                                    ctypes.byref(info), ctypes.sizeof(info))
            if size:
                if (size != ctypes.sizeof(info) or info.pid != row["pid"]
                        or info.uid != row["uid"] or info.ruid != row["ruid"]
                        or (info.start_tvsec, info.start_tvusec) != row["start"]
                        or info.flags & PROC_FLAG_TRACED):
                    return False
                if info.status == SZOMB:
                    return True
                if was_running and info.status == SSTOP:
                    return False
                if was_running and not info.flags & PROC_FLAG_INEXIT:
                    # A count of syscalls is not a clock. On a fast host 96
                    # reads can finish before the dying worker runs at all.
                    # Keep the 1 ms bound. Sample once at the boundary, in
                    # case this thread was descheduled after the last read.
                    if info.status != SRUN or final_read:
                        return False
                    reads += 1
                    final_read = reads >= 4096 or time.monotonic() >= until
                    if not final_read and reads % 8 == 0:
                        # A busy reader can compete with the very worker
                        # whose death it is trying to prove. Give up the
                        # CPU without sleeping or resetting the deadline.
                        # Only a fresh kernel record can prove departure.
                        os.sched_yield()
                        final_read = time.monotonic() >= until
                    continue
            attempt += 1
            if attempt == EXIT_SAMPLES:
                return False
            # During exit the live path may already be unreadable but the
            # full BSD record still reports the same process as running.
            # Wait for actual death only. Neither a live record, an absent
            # path nor the INEXIT flag authorizes a signal or a continuation.
            time.sleep(.004)
            try:
                os.kill(row["pid"], 0)
            except ProcessLookupError:
                return True
    except OSError:
        return False
    return False


def _signal_target(row, suspension=False):
    """Obtain a fresh identity for a signal. Reparenting is allowed, exec is not."""
    pid = row.get("pid")
    if type(pid) is not int or not 1 < pid < 2**31 or pid == os.getpid():
        return errno.EINVAL, None
    if not _signal_identity(row):
        return errno.EAGAIN, None
    try:
        fresh = current(pid, with_status=True) if suspension else current(pid)
        if fresh is None:
            # A missing kernel record can also mean loss of permission.
            os.kill(pid, 0)
            if suspension and _same_zombie(row):
                return errno.ESRCH, None
            return errno.EAGAIN, None
        if not _signal_identity(fresh) or fresh.get("pid") != pid:
            return errno.EAGAIN, None
        if fresh["start"] != row["start"]:
            return errno.ESRCH, None
        if any(fresh[k] != row[k] for k in ("uid", "ruid", "path")):
            return errno.EAGAIN, None
        if suspension and (fresh.get("traced") is not False or type(fresh.get("stopped")) is not bool):
            return errno.EAGAIN, None
        return 0, fresh
    except ProcessLookupError:
        return errno.ESRCH, None
    except PermissionError:
        return errno.EPERM, None


def stopped_if_same(row):
    """Return None only for a vanished or replaced process. Refuse ambiguous stops."""
    error, fresh = _signal_target(row, suspension=True)
    if error == errno.ESRCH:
        return None
    if error:
        raise OSError(error, "Cannot confirm process identity or stop state")
    return fresh["stopped"]


def exited_while_held(row):
    """Only after an exact, owned stop was seen running or CONT returned
    EALREADY. Never signal, revive, or count a live/ambiguous identity as
    gone. Reaping by the parent is also possible during a group resume.
    """
    return (_signal_identity(row) and 1 < row["pid"] < 2**31 and row["pid"] != os.getpid()
            and _same_zombie(row, was_running=True))


def held_if_same(row):
    """Journal entries only. An observed run is a veto unless death is proved."""
    stopped = stopped_if_same(row)
    if stopped is False and exited_while_held(row):
        return None
    return stopped


def reassert_stop(row):
    """After a pending CONT, STOP must be delivered even when the kernel
    still reports SSTOP. Never handle an unverified or traced identity."""
    error, _ = _signal_target(row, suspension=True)
    if error:
        return error
    try:
        os.kill(row["pid"], signal.SIGSTOP)
        return 0
    except ProcessLookupError:
        return errno.ESRCH
    except PermissionError:
        return errno.EPERM


def signal_if_same(row, sig):
    """Re-check the executable, owner and kernel start time before signalling."""
    suspension = sig in (signal.SIGSTOP, signal.SIGCONT)
    error, fresh = _signal_target(row, suspension)
    if error:
        return error
    if suspension and fresh["stopped"] != (sig == signal.SIGCONT):
        return errno.EALREADY
    try:
        os.kill(row["pid"], sig)
        return 0
    except ProcessLookupError:
        return errno.ESRCH
    except PermissionError:
        return errno.EPERM
