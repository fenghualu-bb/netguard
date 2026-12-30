"""Pause only the same target tree as hard isolation. Never grant network access.

The caller still enforces pf, checks the grant and falls back to terminate()
on any uncertain hold. An interrupted signal transaction is never authority
to send SIGCONT. The process journal belongs to the root daemon, per boot.
"""
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import signal
import stat
import time
import uuid

from . import claude, paths, procs, util


class Error(RuntimeError):
    pass


class Busy(Error):
    """Another verifier owns the journal. No authority passes to a waiter."""


class Delayed(Error):
    """The kernel still reports stopped, and a fresh stop has been confirmed."""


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
                            raise Busy("等待进程保护超时")
                        time.sleep(.005)
                yield
            finally:
                os.close(fd)
    except Error:
        raise
    except Exception as exc:
        raise Error("无法核实进程暂停状态") from exc


def _witness():
    # A second root-only record. Its checksum is for interrupted or
    # truncated writes. Root ownership, boot and kernel identity are
    # separate mandatory checks. It never gives permission to signal.
    try:
        fd = os.open(_path() + ".required", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        _check_file(f.fileno())
        stamp, _, mirror = f.read().partition(b"\n")
        stamp = stamp.decode("ascii")
    boot, digest = stamp.split(" ")
    if str(uuid.UUID(boot)) != boot or len(digest) != 64 or bytes.fromhex(digest).hex() != digest:
        raise Error("暂停凭据无效")
    if mirror and hashlib.sha256(mirror).hexdigest() != digest:
        raise Error("暂停备份不完整")
    return boot, digest, mirror


def _restore_primary():
    # Only the hold pass may repair a lost or torn primary. A verifier,
    # a close request or a resume must still reject the same fault. Never
    # choose between conflicting well-formed records or follow a link.
    witness = _witness()
    if not witness or not witness[2] or witness[0] != _boot():
        return False
    try:
        fd = os.open(_path(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        pass
    else:
        with os.fdopen(fd, "rb") as f:
            _check_file(f.fileno())
            try:
                json.load(f)
                return False
            except (ValueError, UnicodeError):
                pass
    data = json.loads(witness[2])
    if data.get("boot") != witness[0] or data.get("changing") is not False or data.get("version") != 2:
        return False
    util.write_text(_path(), witness[2].decode("ascii"), mode=0o600)
    return True


def _presence(value=None):
    # The lock inode is never replaced. One boot UUID (no process data)
    # distinguishes an empty cohort from the loss of both record files.
    # The journal lock is held by the caller, including across fsync.
    try:
        fd = os.open(_path() + ".lock", (os.O_RDONLY if value is None else os.O_RDWR)
                     | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if value is None:
            return False
        raise
    try:
        _check_file(fd)
        if value is None:
            marker = os.read(fd, 37)
            if not marker:
                return False
            boot = marker.decode("ascii")
            if str(uuid.UUID(boot)) != boot:
                raise Error("暂停标记损坏")
            return boot == _boot()
        data = _boot().encode("ascii") if value else b""
        if os.read(fd, 37) != data:
            if data and os.pwrite(fd, data, 0) != len(data):
                raise Error("无法标记暂停事务")
            os.ftruncate(fd, len(data))
            os.fsync(fd)
    finally:
        os.close(fd)


def _read():
    witness = _witness()
    try:
        fd = os.open(_path(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if (witness and witness[0] == _boot()) or _presence():
            raise Error("暂停记录遗失，拒绝恢复")
        return {}, False
    with os.fdopen(fd, "rb") as f:
        _check_file(f.fileno())
        raw = f.read()
        data = json.loads(raw)
    if (witness and witness[0] == _boot() and
            (witness[1] != hashlib.sha256(raw).hexdigest() or data.get("boot") != witness[0])):
        raise Error("暂停记录与凭据不一致")
    if (not isinstance(data, dict) or set(data) != {"version", "boot", "changing", "rows"}
            or type(data["version"]) is not int or data["version"] not in (1, 2) or type(data["changing"]) is not bool
            or not isinstance(data["rows"], list) or not data["rows"] or not isinstance(data["boot"], str)):
        raise Error("暂停记录格式无效")
    if str(uuid.UUID(data["boot"])) != data["boot"]:
        raise Error("暂停记录缺少启动会话标识")
    if data["boot"] != _boot():
        return {}, False
    rows = {}
    keys = {"pid", "uid", "ruid", "path", "start", "origin"}
    if data["version"] == 2:
        if not witness or witness[0] != data["boot"]:
            raise Error("暂停记录缺少凭据")
        keys |= {"family", "role", "late"}
    for row in data["rows"]:
        if not isinstance(row, dict) or set(row) != keys:
            if not (data["version"] == 2 and isinstance(row, dict) and set(row) == keys | {"unit"}
                    and uuid.UUID(row["unit"]).hex == row["unit"] and row["origin"] == "desktop"):
                raise Error("暂停记录不完整")
        row["start"] = tuple(row["start"])
        if (not procs._signal_identity(row) or not 1 < row["pid"] < 2**31 or row["pid"] == os.getpid()
                or row["pid"] in rows or row["origin"] not in ("desktop", "cli") or claude.excluded(row["path"])):
            raise Error("暂停记录缺少可信进程身份")
        if data["version"] == 1:
            # Legacy rows have no trusted common ancestor. Keep each separate.
            row.update(role="child", late=False, family=uuid.uuid5(uuid.UUID(data["boot"]),
                       str((row["pid"], row["start"]))).hex)
        if (uuid.UUID(row["family"]).hex != row["family"] or type(row["late"]) is not bool
                or row["role"] not in ("main", "helper", "embedded", "cli", "child", "updater")):
            raise Error("暂停进程的分组无效")
        rows[row["pid"]] = row
    return rows, data["changing"]


def _save(rows, changing=False):
    if rows:
        data = dict(version=2, boot=_boot(), changing=changing, rows=list(rows.values()))
        text = json.dumps(data, ensure_ascii=True)
        stamp = data["boot"] + " " + hashlib.sha256(text.encode("ascii")).hexdigest()
        _presence(True)
        util.write_text(_path() + ".required", stamp + "\n" + text, mode=0o600)
        util.write_text(_path(), text, mode=0o600)
    else:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(_path())
        with contextlib.suppress(FileNotFoundError):
            os.unlink(_path() + ".required")
        _presence(False)


def _group(batch, owned, targets, late):
    # Random, boot-local family IDs survive reparenting. Never join a new
    # main or independent CLI to a previous family just because paths match.
    by_pid = {e["row"]["pid"]: e for e in targets}
    for pid, row in batch.items():
        kind = by_pid[pid]["role"]
        if (kind == "helper" and "/Library/Application Support/Claude/" in row["path"]
                and os.path.basename(row["path"]).lower() == "claude"):
            kind = "embedded"
        row["role"] = "child" if kind == "descendant" else kind
        row["late"] = late
    for pid, row in batch.items():
        trail = []
        while pid in batch and "family" not in batch[pid]:
            item = batch[pid]
            if pid in trail:
                raise Error("进程树存在循环")
            trail.append(pid)
            parent = by_pid[pid]["row"].get("ppid")
            owner = owned.get(parent) or batch.get(parent)
            if (item["role"] in ("main", "cli") or not owner or
                    any(item[k] != owner[k] for k in ("origin", "uid", "ruid"))):
                break
            pid = parent
        root = owned.get(pid) or batch[pid]
        key = root.get("family") or uuid.uuid4().hex
        unit = root.get("unit")
        for child in reversed(trail):
            entry = batch[child]
            entry.update(family=key, late=root["late"])
            # One independently selectable embedded tree, even after
            # reparenting. A sibling in the same window is never implied.
            if entry["role"] == "embedded" and not unit:
                unit = uuid.uuid4().hex
            if unit:
                entry["unit"] = unit


def _confirm(rows, stopped):
    """Check the kernel state of every target, even if kill(2) returned success."""
    waiting = list(rows)
    until = time.monotonic() + .10
    while waiting:
        waiting = [r for r in waiting if procs.stopped_if_same(r) not in (stopped, None)]
        if waiting:
            if time.monotonic() >= until:
                if not stopped:
                    raise Delayed("恢复信号已送达，内核尚未确认")
                raise Error("进程未按预期暂停")
            time.sleep(.005)


class Hold:
    def __init__(self, engine):
        self.engine = engine
        self.late = False
        self.repaired = False

    def pending(self):
        try:
            for path in (_path(), _path() + ".required"):
                try:
                    os.lstat(path)
                    return True
                except FileNotFoundError:
                    pass
            try:
                marker = os.lstat(_path() + ".lock")
            except FileNotFoundError:
                return False
            return not stat.S_ISREG(marker.st_mode) or bool(marker.st_size)
        except OSError as exc:
            raise Error("无法读取暂停记录") from exc

    def snapshot(self):
        with _locked(self.engine):
            rows, changing = _read()
            if changing:
                raise Error("暂停操作中断")
            return rows

    def count(self):
        try:
            return len(self.snapshot())
        except Exception as exc:
            raise Error("无法核实暂停记录") from exc

    def confirm_contention(self):
        """Read-only fallback. A busy flock is not a permission to skip a
        new target. Require a stable journal and every real kernel stop.
        """
        with self.engine.lock:
            rows, changing = _read()
            if changing or not rows or _maintenance():
                raise Error("暂停记录变更未完成")
            targets = self.engine.classify()["entries"]
            found = {claude.identity(t["row"]) for t in targets}
            if any(procs.stopped_if_same(r) is not True for r in rows.values()):
                raise Error("暂停归属无法复核")
            if (not {claude.identity(r) for r in rows.values()} <= found
                    or any(procs.stopped_if_same(t["row"]) is not True for t in targets)
                    or (rows, False) != _read()):
                raise Error("暂停记录或进程已变更")
            return len(rows)

    def hold(self):
        """Stop all classified targets, then rescan for children born during the stop."""
        with _locked(self.engine):
            if _maintenance():
                raise Error("维护期间不能新建或恢复进程暂停记录")
            self.repaired = False
            try:
                owned, changing = _read()
            except (Error, ValueError):
                if not _restore_primary():
                    raise
                owned, changing = _read()
                self.repaired = True
            if changing:
                raise Error("上次进程操作中断，不能确认暂停归属")
            self.late = self.late or bool(owned)
            self.engine.attempts.clear()
            self.engine.residual_since = None
            for _ in range(5):
                before = set(owned)
                for pid, row in list(owned.items()):
                    stopped = procs.held_if_same(row)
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
                    prior = owned.get(row["pid"])
                    stopped = (procs.held_if_same(prior) if prior and claude.identity(prior) == claude.identity(row)
                               else procs.stopped_if_same(row))
                    if stopped is False:
                        if prior:
                            raise Error("已暂停的进程发生变化")
                        batch[row["pid"]] = {k: row[k] for k in ("pid", "uid", "ruid", "start", "path")}
                        batch[row["pid"]]["origin"] = target["origin"]
                if not batch:
                    seen = {claude.identity(t["row"]) for t in targets}
                    for pid, row in list(owned.items()):
                        if claude.identity(row) not in seen:
                            if procs.stopped_if_same(row) is not None:
                                raise Error("无法在进程表中确认已暂停的进程")
                            del owned[pid]  # exit or PID replacement confirmed by the kernel
                    if set(owned) != before or (not owned and self.pending()):
                        _save(owned)
                    self.late = True
                    self.owned_count = len(owned)
                    self.observed_count = len(targets)
                    return len(targets)
                _group(batch, owned, targets, self.late)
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
                stopped = procs.held_if_same(row)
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
                elif result == errno.EALREADY and procs.exited_while_held(row):
                    continue
                elif result != errno.ESRCH:
                    raise Error("恢复进程失败")
            try:
                _confirm(live, False)
            except Delayed:
                # Undo a partial continuation. A returned SIGCONT is not proof
                # the process ran. Reassert STOP even for a pending CONT.
                if authorized() is not True:
                    raise Error("恢复复查时授权已失效")
                again = {}
                for row in live:
                    if procs.stopped_if_same(row) is None:
                        continue
                    result = self.engine.sender(row, signal.SIGSTOP)
                    if result == errno.EALREADY:
                        result = procs.reassert_stop(row)
                    if result == 0:
                        again[row["pid"]] = row
                    elif result != errno.ESRCH:
                        raise Error("无法重新确认暂停")
                _confirm(again.values(), True)
                if authorized() is not True:
                    raise Error("重新暂停时授权已失效")
                _save(again)
                raise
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
