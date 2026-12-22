"""A crash invalidates a controlled launch even before its observation expires.

The watcher alone holds a POSIX write lock on byte zero of a fresh inode.
Readers only ask the kernel about a conflicting writer. They never take a
lock, talk to a service or infer authority from the presence of the file.
This is distinct from state.lock and can only remove launch privileges.
"""
import contextlib
import os
import stat
import struct
import sys
import tempfile
import threading
import time

from . import paths


NAME = "watch.lease"


def _tag(info, pid):
    return "%d:%d:%d:%d" % (pid, info.st_dev, info.st_ino, info.st_ctime_ns)


@contextlib.contextmanager
def hold(root):
    """Keep one descriptor for an uninterrupted series of good samples.

    Closing any descriptor for this inode in the writer would release POSIX
    locks. Never reopen it from the daemon. A later watch gets a new inode.
    Failure must not interrupt ordinary protection or recovery.
    """
    fd = temporary = None
    stamp = None
    try:
        try:
            import fcntl
            fd, temporary = tempfile.mkstemp(dir=root, prefix=".watch-")
            os.set_inheritable(fd, False)
            os.fchmod(fd, 0o644)
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1)
            os.replace(temporary, os.path.join(root, NAME))
            temporary = None
            stamp = _tag(os.fstat(fd), os.getpid())
        except (ImportError, OSError, AttributeError):
            pass
        yield stamp
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary)


@contextlib.contextmanager
def owner(root):
    """Retire the kernel lock before attempting any replacement or disk I/O."""
    with contextlib.ExitStack() as stack:
        def replace(acquire=True):
            stack.close()
            if acquire:
                return stack.enter_context(hold(root))

        yield replace


def _versions():
    # Only metadata of existing files. Never reopen the lease in its owner.
    try:
        result = []
        root = os.path.dirname(paths.STATE)
        for path in (paths.CONFIG, paths.STATE, paths.STATUS,
                     os.path.join(root, "strict.target"), os.path.join(root, "strict.bound")):
            info = os.lstat(path)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                return None
            result.append((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
        return tuple(result)
    except OSError:
        return None


class ClientHold:
    """One sampler, one independent process scanner. No I/O under this lock.

    A withdrawal cannot be hidden by an A/B/A sequence between scans. A
    signal request isn't proof of exit. Require a later scan without a
    target or a signal failure, then a new matching publication.
    """
    def __init__(self):
        self._lock = threading.Lock()
        self._enabled = False
        self._invalid = False
        self._pending = self._live = None

    def configure(self, enabled):
        with self._lock:
            if enabled != self._enabled:
                self._enabled = enabled
                self._invalid = False
                self._live = None
                self._pending = object() if enabled else None
                return True
            return False

    def ready(self):
        with self._lock:
            return self._pending is None and not self._invalid

    def invalidated(self):
        with self._lock:
            return self._invalid

    def retire(self, force):
        with self._lock:
            self._invalid = False
            if self._enabled and (force or self._live is not None):
                self._pending, self._live = object(), None

    def publish(self, enrollment, stamp, wall, mono, deadline):
        with self._lock:
            if not self._enabled:
                return True
            if self._invalid or self._pending is not None or not enrollment or not stamp:
                return False
            self._live = (enrollment, stamp, wall, mono, deadline)
            return True

    def inspect(self, enrollment, stamp, now, mono):
        with self._lock:
            if not self._enabled:
                return None
            if self._live is not None:
                expected, writer, wall, start, end = self._live
                if (enrollment == expected and writer == stamp and wall <= now < end
                        and mono >= start and abs(now - wall - (mono - start)) < .25):
                    return None
                # Only the sampler may close or replace the POSIX writer.
                # It must retire the old writer even if time has recovered.
                self._invalid = True
                self._live = None
            if self._pending is None:
                self._pending = object()
            return self._pending

    def cleared(self, ticket):
        with self._lock:
            if self._pending is ticket:
                self._pending = None


class Approval:
    """Veto only. Forget old sessions even if no reader ran during the fault.

    Owned by the single sampling loop. No callback here grants, writes the
    firewall snapshot, changes the allow-list or releases an isolation.
    """
    def __init__(self, replace, monotonic=time.monotonic):
        self._replace = replace
        self._mono = monotonic
        self.stamp = replace()
        self._previous = None
        self.clients = None

    def monitor_clients(self):
        self.clients = ClientHold()

    def client_scan(self, enrollment, now):
        return self.clients.inspect(enrollment, self.stamp, now, self._mono())

    def visible_stamp(self):
        return self.stamp if not self.clients or self.clients.ready() else None

    def retire(self, *, force=False):
        if self._previous is None and not force:
            return False
        self._previous = None
        self.stamp = None
        if self.clients:
            self.clients.retire(force)
        # A negative observation only closes the descriptor. File creation
        # waits for a new full sample and cannot delay ordinary isolation.
        self._replace(False)
        return True

    def current(self, now):
        if self._previous is None:
            return False
        elapsed = self._mono() - self._start
        if ((self.clients and self.clients.invalidated())
                or not self._wall <= now < self._deadline or not elapsed >= 0
                or not abs(now - self._wall - elapsed) < .25):
            self.retire()
            return False
        return True

    def inspect(self, now, interrupted=False):
        # Before sampling, detect any intervening commit, even if the
        # next tick would produce exactly the same address and timestamp.
        if interrupted or (self.current(now) and self._files != _versions()):
            self.retire()

    def begin(self, now, interrupted=False):
        self.inspect(now, interrupted)
        if not self.stamp:
            self.stamp = self._replace()

    def compare(self, **fields):
        if self._previous is not None and any(self._previous.get(k) != v for k, v in fields.items()):
            return self.retire()
        return False

    def published(self, status, now):
        review = status.get("egress_review") or {}
        obs = status.get("observations") or {}
        if (not self.stamp or self.stamp != obs.get("watch_stamp") or not review.get("matched")
                or review["valid_until"] <= now):
            self.retire()
            return
        versions = _versions()
        if not versions:
            # No safe baseline to compare next time. Retire even a newly
            # published positive result that has not yet had a reader.
            self.retire(force=True)
            return
        self._previous = {k: obs.get(k) for k in
                          ("enrollment_stamp", "tun", "route", "tun_binding", "identity",
                           "policy_key", "egress", "claude_egress")}
        self._files = versions
        self._start, self._wall, self._deadline = self._mono(), now, review["valid_until"]
        if self.clients and not self.clients.publish(obs.get("enrollment_stamp"), self.stamp, now,
                                                    self._start, self._deadline):
            self.retire(force=True)


def _writer(fd):
    import fcntl

    # Darwin struct flock, <sys/fcntl.h>. F_GETLK reports the PID of a
    # conflicting POSIX writer. A shared lock or unlocked file cannot pass.
    if sys.platform != "darwin":
        return None
    record = struct.Struct("=qqihh")
    data = fcntl.fcntl(fd, fcntl.F_GETLK, record.pack(0, 1, 0, fcntl.F_RDLCK, os.SEEK_SET))
    first, size, pid, kind, origin = record.unpack(data)
    if kind == fcntl.F_WRLCK and pid > 1 and first == 0 and size == 1 and origin == os.SEEK_SET:
        return pid
    return None


def holder(root, owner):
    """Read from an independent process only. A stale empty file proves nothing."""
    try:
        path = os.path.join(root, NAME)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != 0
                    or info.st_uid != owner or info.st_mode & 0o022):
                return None
            pid = _writer(fd)
            if pid and _tag(info, pid) == _tag(os.lstat(path), pid):
                return _tag(info, pid)
        finally:
            os.close(fd)
    except (ImportError, OSError, AttributeError, ValueError, struct.error):
        return None
    return None


def active(root, owner, stamp):
    return isinstance(stamp, str) and bool(stamp) and holder(root, owner) == stamp
