"""Pause only the same target tree as hard isolation. Never grant network access.

The caller still enforces pf, checks the grant and falls back to terminate()
on any uncertain hold. An interrupted signal transaction is never authority
to send SIGCONT. The process journal belongs to the root daemon, per boot.
"""
import contextlib
import ctypes
import errno
import fcntl
import json
import os
import signal
import stat
import time
import uuid

from . import claude, paths, procs, util


class Error(RuntimeError):
    pass


def _boot():
    size = ctypes.c_size_t(64)
    data = ctypes.create_string_buffer(size.value)
    if ctypes.CDLL(None).sysctlbyname(b"kern.bootsessionuuid", data, ctypes.byref(size), None, 0):
        raise Error("无法确认当前启动会话")
    return str(uuid.UUID(data.value.decode("ascii")))


def _path():
    return os.path.join(os.path.dirname(paths.STATE), "claude-held.json")


def _maintenance():
    return os.path.lexists(os.path.join(os.path.dirname(paths.STATE), "strict.maintenance"))


def _check_file(fd):
    s = os.fstat(fd)
    if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid()
            or s.st_nlink != 1 or stat.S_IMODE(s.st_mode) != 0o600):
        raise Error("暂停记录权限异常")


@contextlib.contextmanager
def _locked(engine):
    # Separate from StateLock: the process enforcer must not wait for a probe.
    # Lock order: caller state lock (optional), engine.lock, journal flock.
    try:
        with engine.lock:
            parent = os.lstat(os.path.dirname(_path()))
            if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
                raise Error("暂停记录目录权限异常")
            fd = os.open(_path() + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            try:
                _check_file(fd)
                deadline = time.monotonic() + .20
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise Error("等待进程保护超时")
                        time.sleep(.005)
                yield
            finally:
                os.close(fd)
    except Error:
        raise
    except Exception as exc:
        raise Error("无法核实进程暂停状态") from exc


def _read():
    try:
        fd = os.open(_path(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}, False
    with os.fdopen(fd, "rb") as f:
        _check_file(f.fileno())
        data = json.load(f)
    if (not isinstance(data, dict) or set(data) != {"version", "boot", "changing", "rows"}
            or type(data["version"]) is not int or data["version"] != 1 or type(data["changing"]) is not bool
            or not isinstance(data["rows"], list) or not data["rows"] or not isinstance(data["boot"], str)):
        raise Error("暂停记录格式无效")
    if str(uuid.UUID(data["boot"])) != data["boot"]:
        raise Error("暂停记录缺少启动会话标识")
    if data["boot"] != _boot():
        return {}, False
    rows = {}
    for row in data["rows"]:
        if not isinstance(row, dict) or set(row) != {"pid", "uid", "ruid", "path", "start", "origin"}:
            raise Error("暂停记录不完整")
        row["start"] = tuple(row["start"])
        if (not procs._signal_identity(row) or not 1 < row["pid"] < 2**31 or row["pid"] == os.getpid()
                or row["pid"] in rows or row["origin"] not in ("desktop", "cli") or claude.excluded(row["path"])):
            raise Error("暂停记录缺少可信进程身份")
        rows[row["pid"]] = row
    return rows, data["changing"]


def _save(rows, changing=False):
    if rows:
        data = dict(version=1, boot=_boot(), changing=changing, rows=list(rows.values()))
        util.write_text(_path(), json.dumps(data, ensure_ascii=True), mode=0o600)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(_path())


def _confirm(rows, stopped):
    """Check the kernel state of every target, even if kill(2) returned success."""
    waiting = list(rows)
    until = time.monotonic() + .10
    while waiting:
        waiting = [r for r in waiting if procs.stopped_if_same(r) not in (stopped, None)]
        if waiting:
            if time.monotonic() >= until:
                raise Error("进程未按预期暂停或恢复")
            time.sleep(.005)


class Hold:
    def __init__(self, engine):
        self.engine = engine

    def pending(self):
        try:
            os.lstat(_path())
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise Error("无法读取暂停记录") from exc

    def count(self):
        try:
            rows, changing = _read()
            return 0 if changing else len(rows)
        except Exception as exc:
            raise Error("无法核实暂停记录") from exc

    def hold(self):
        """Stop all classified targets, then rescan for children born during the stop."""
        with _locked(self.engine):
            if _maintenance():
                raise Error("维护期间不能新建或恢复进程暂停记录")
            owned, changing = _read()
            if changing:
                raise Error("上次进程操作中断，不能确认暂停归属")
            self.engine.attempts.clear()
            self.engine.residual_since = None
            for _ in range(5):
                before = set(owned)
                for pid, row in list(owned.items()):
                    stopped = procs.stopped_if_same(row)
                    if stopped is None:
                        del owned[pid]
                    elif not stopped:
                        raise Error("已暂停的进程被外部恢复")
                    else:
                        self.engine.tracked[claude.identity(row)] = row["origin"]
                targets = self.engine.classify()["entries"]
                batch = {}
                for target in targets:
                    row = target["row"]
                    stopped = procs.stopped_if_same(row)
                    if stopped is False:
                        if row["pid"] in owned:
                            raise Error("已暂停的进程发生变化")
                        batch[row["pid"]] = {k: row[k] for k in ("pid", "uid", "ruid", "start", "path")}
                        batch[row["pid"]]["origin"] = target["origin"]
                if not batch:
                    if not owned.keys() <= {t["row"]["pid"] for t in targets}:
                        raise Error("无法在进程表中确认已暂停的进程")
                    if set(owned) != before or (not owned and self.pending()):
                        _save(owned)
                    return len(targets)
                # Journal before the first STOP, even when a later signal fails.
                _save({**owned, **batch}, changing=True)
                for pid, row in batch.items():
                    result = self.engine.sender(row, signal.SIGSTOP)
                    if result == 0:
                        owned[pid] = row
                    elif result not in (errno.ESRCH, errno.EALREADY):
                        raise Error("暂停进程失败")
                _confirm(owned.values(), True)
                _save(owned)
            raise Error("无法确认全部子进程已暂停")

    def resume(self, authorized):
        """Restore only our confirmed stops. No state file grants permission by itself."""
        if not self.pending():
            return 0
        with _locked(self.engine):
            if _maintenance():
                raise Error("维护期间不能新建或恢复进程暂停记录")
            owned, changing = _read()
            if changing:
                raise Error("进程操作中断，拒绝恢复")
            live = []
            for row in owned.values():
                stopped = procs.stopped_if_same(row)
                if stopped is False:
                    raise Error("进程已由外部恢复")
                if stopped:
                    live.append(row)
            if not live:
                _save({})
                return 0
            if authorized() is not True:
                raise Error("没有有效的恢复授权")
            _save(owned, changing=True)
            count = 0
            for row in live:
                if authorized() is not True:
                    raise Error("授权已失效，停止恢复")
                result = self.engine.sender(row, signal.SIGCONT)
                if result == 0:
                    count += 1
                elif result != errno.ESRCH:
                    raise Error("恢复进程失败")
            _confirm(live, False)
            if authorized() is not True:
                raise Error("恢复期间授权已失效")
            _save({})
            return count

    def terminate(self):
        """Enforce the old kill policy even when journal checks fail."""
        if not self.pending():
            return self.engine.isolate_now()
        attempted = False
        try:
            with _locked(self.engine):
                rows, _ = _read()
                for row in rows.values():
                    self.engine.tracked[claude.identity(row)] = row["origin"]
                attempted = True
                count = self.engine.isolate_now()
                # Also enforce a known, detached child missing from the latest snapshot.
                seen = {claude.identity(e["row"]) for e in self.engine.last["entries"]}
                for row in rows.values():
                    if claude.identity(row) not in seen:
                        result = self.engine.sender(row, signal.SIGKILL)
                        if result == 0:
                            count += 1
                        elif result != errno.ESRCH:
                            self.engine.isolation_failures += 1
                if not self.engine.isolation_failures:
                    _save({})
                else:
                    _save(rows, changing=True)
                return count
        except Error:
            if not attempted:
                count = self.engine.isolate_now()
                self.engine.isolation_failures += 1
                return count
            raise


def discard():
    """Explicit emergency shutdown only. Reject failed or uncertain termination."""
    if not _maintenance():
        raise Error("未进入紧急维护")
    with _locked(claude.Engine({})):
        rows, _ = _read()
        for row in rows.values():
            if procs.signal_if_same(row, signal.SIGKILL) not in (0, errno.ESRCH):
                raise Error("无法确认已暂停的进程已结束")
        _save({})
