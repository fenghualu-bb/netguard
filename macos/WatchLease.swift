import Foundation
import Darwin

// Read-only check shared by the menu and the independent filter preview.
// The app checks on reload. The filter checks again on each covered decision.
enum WatchLease {
    private static let flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK

    static func installed(_ stamp: String?) -> Bool {
        let dir = open("/Library/NetGuard", flags | O_DIRECTORY)
        guard dir >= 0 else { return false }
        defer { close(dir) }
        var info = stat()
        guard fstat(dir, &info) == 0, info.st_uid == 0, (info.st_mode & 0o022) == 0 else { return false }
        return active(stamp, in: dir, owner: 0)
    }

    // An old pair of green JSON files can outlive the process which measured
    // the path. Query a conflicting POSIX writer without ever taking the lock.
    static func active(_ stamp: String?, in dir: Int32, owner: uid_t) -> Bool {
        guard let stamp = stamp else { return false }
        let fd = openat(dir, "watch.lease", flags)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var file = stat()
        guard fstat(fd, &file) == 0, (file.st_mode & S_IFMT) == S_IFREG,
              file.st_nlink == 1, file.st_uid == owner, (file.st_mode & 0o022) == 0,
              file.st_size == 0 else { return false }
        var held = flock()
        held.l_len = 1
        held.l_type = Int16(F_RDLCK)
        held.l_whence = Int16(SEEK_SET)
        guard fcntl(fd, F_GETLK, &held) == 0, held.l_pid > 1, held.l_start == 0,
              held.l_len == 1, held.l_type == Int16(F_WRLCK), held.l_whence == Int16(SEEK_SET)
        else { return false }
        var live = stat()
        guard fstatat(dir, "watch.lease", &live, AT_SYMLINK_NOFOLLOW) == 0,
              live.st_dev == file.st_dev, live.st_ino == file.st_ino,
              live.st_ctimespec.tv_sec == file.st_ctimespec.tv_sec,
              live.st_ctimespec.tv_nsec == file.st_ctimespec.tv_nsec else { return false }
        let ns = String(format: "%lld%09ld", Int64(file.st_ctimespec.tv_sec), file.st_ctimespec.tv_nsec)
        return stamp == "\(held.l_pid):\(file.st_dev):\(file.st_ino):\(ns)"
    }
}
