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


NAME = "watch.lease"


def _tag(info, pid):
    return "%d:%d:%d:%d" % (pid, info.st_dev, info.st_ino, info.st_ctime_ns)


@contextlib.contextmanager
def hold(root):
    """Keep this single descriptor open throughout watch, including slow probes.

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
