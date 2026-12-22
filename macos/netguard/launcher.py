"""Explicit, unprivileged launch paths. Never replace Claude, its links or a user's shell."""
import contextlib
import os
from functools import partial
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import threading
import time

from . import claude, control, port_keeper, probes, route_events, tunnel, util
from .launch_gate import Gate, Rechecking, Refused, check

APP = Path("/Applications/Claude.app")
SANDBOX = "/usr/bin/sandbox-exec"
REQUIREMENT = ('anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
               'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
               'and certificate leaf[subject.OU] = "Q6L2SF6YDW" and identifier "%s"')


def executable(code):
    if code:
        path = (Path.home() / ".local/bin/claude").resolve(strict=True)
        check(path.is_file() and os.access(path, os.X_OK) and claude.role(str(path), [], []) == "cli",
              "未找到受支持的原生 Claude Code。")
    else:
        path = APP
        check(path.is_dir() and path.resolve(strict=True) == path, "未找到标准路径的 Claude 桌面版。")
    return path


def image_stamp(path, code):
    """Detect routine updates across codesign, route checks and slow launch setup.

    The root directory inode alone does not change on an in-place update.
    This is a veto on stale preflight, not an atomic signed execution primitive.
    """
    records = []
    invalid = "无法确认启动程序和辅助程序版本。"

    def record(item, directory=False):
        info = item.lstat()
        check(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode), invalid)
        records.append((item, info.st_dev, info.st_ino, info.st_size, info.st_mode,
                        info.st_ctime_ns, info.st_mtime_ns))

    def bundle(root):
        contents = root / "Contents"
        macos = contents / "MacOS"
        record(root, True)
        record(contents, True)
        record(contents / "Info.plist")
        record(macos, True)
        record(macos / root.stem)

    try:
        if code:
            record(path)
        else:
            bundle(path)
            frameworks = path / "Contents/Frameworks"
            record(frameworks, True)
            for item in sorted(frameworks.iterdir()):
                if item.name.startswith("Claude Helper") and item.suffix == ".app":
                    bundle(item)
        return tuple(records)
    except OSError:
        raise Refused(invalid) from None


def verify_signature(path, code):
    before = image_stamp(path, code)
    identifier = "com.anthropic.claude-code" if code else "com.anthropic.claudefordesktop"
    result = util.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + REQUIREMENT % identifier,
                       str(path)], timeout=30)
    check(result.returncode == 0, "无法确认 Anthropic 原版签名。请保留已有的启动包装器，不要覆盖它。")
    check(image_stamp(path, code) == before, "签名检查期间程序已变化，请重试。")
    return before


def desktop_running(gate):
    rows = gate.probe.processes()
    check(rows, "无法确认桌面版运行状态。")
    return any(row["uid"] == os.getuid() and
               claude.role(row.get("path") or row["comm"], (), gate.cfg["claude_app_paths"]) == "main"
               for row in rows)


def has_desktop_conflict(rows, uid, roots):
    """An existing Desktop instance or helper may inherit an earlier network path.

    Only veto a new launch. These wider matches never authorize Code, identify
    processes for termination or assume that another launch path is protected.
    """
    unknown = "无法确认桌面版及其辅助进程的运行状态。"
    check(isinstance(rows, (list, tuple)) and rows and type(uid) is int and uid > 0, unknown)
    for row in rows:
        check(isinstance(row, dict) and type(row.get("uid")) is int and row["uid"] >= 0, unknown)
        if row["uid"] != uid:
            continue
        path = row.get("path", row.get("comm"))
        check(isinstance(path, str) and os.path.isabs(path) and "\0" not in path, unknown)
        if claude.role(path, (), roots) in claude.DESKTOP_ROLES:
            return True
        # A copy launched from a disk image, Downloads or a translocated
        # directory may not appear in the installed bundle inventory.
        if not claude.excluded(path) and ("/Claude.app/Contents/" in path or re.search(
                r"\.app/Contents/MacOS/Claude(?: Helper(?: \([^/()]+\))?)?\Z", path)):
            return True
    return False


def check_desktop_idle(gate):
    # Rediscover renamed installations on each side of the slow signature
    # and exit checks. Take the process snapshot after bundle discovery.
    user = gate.probe.console_user()
    check(user and user[1] == os.getuid(), "当前桌面用户已变化，拒绝启动。")
    home = gate.probe.user_home(user)
    check(isinstance(home, str) and os.path.isabs(home), "无法确认当前用户的应用目录。")
    roots = list(gate.cfg["claude_app_paths"]) + probes.find_claude_apps(home)
    check(not has_desktop_conflict(gate.probe.processes(), user[1], roots),
          "检测到 Claude 桌面版、辅助进程或更新程序。请退出已有实例并等待更新完成后重试。")


def sandbox(port):
    check(type(port) is int and 1 <= port <= 65535, "本次启动的端口无效。")
    return [SANDBOX, "-p", '(version 1)(allow default)(deny network*)'
            '(allow network-outbound (remote tcp "localhost:%d"))' % port]


def environment(port, source):
    env = {k: v for k, v in source.items() if k.lower() not in
           ("http_proxy", "https_proxy", "all_proxy", "no_proxy") and not k.startswith("DYLD_")}
    endpoint = "http://127.0.0.1:%d" % port
    env.update(HTTPS_PROXY=endpoint, HTTP_PROXY=endpoint, https_proxy=endpoint, http_proxy=endpoint,
               NO_PROXY="", no_proxy="", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    return env


def supervise(gate, path, args, before_launch):
    relay = tunnel.Relay(gate)
    ports = port_keeper.Custody()
    previous = {}

    def cancel(*_):
        # A Python signal may interrupt a thread holding a relay lock. The
        # next liveness check performs the actual shutdown outside the handler.
        relay.cancelled = True

    try:
        relay.renew()
        command = sandbox(relay.port) + [str(path)] + list(args)
        # Only the foreground CLI handles terminal interrupts. exec resets the caught handler.
        for sig, handler in ((signal.SIGINT, lambda *_: None), (signal.SIGTERM, cancel), (signal.SIGHUP, cancel)):
            previous[sig] = signal.signal(sig, handler)
        env = environment(relay.port, os.environ)

        def arm(deadline):
            try:
                ports.arm(relay, command, env, subprocess.Popen, deadline)
            except (OSError, RuntimeError, ValueError):
                raise Refused("无法独立保留本次中继端口，拒绝启动。") from None

        before_launch(gate, arm=arm)
        check(relay.live(), "启动前核验已过期，拒绝启动。")
        try:
            child = ports.start()
        except (OSError, RuntimeError):
            raise Refused("未能确认端口保留进程与受限子进程，拒绝启动。") from None
        worker = threading.Thread(target=relay.run, args=(child.pid,), daemon=True)
        worker.start()
        while child.poll() is None:
            if ports.keeper.poll() is not None:
                # A normal NOTE_EXIT can race our first child.poll(). Stop
                # forwarding before waiting to distinguish the two events.
                relay.withdraw()
                try:
                    child.wait(timeout=0.25)
                    break
                except subprocess.TimeoutExpired:
                    raise Refused("端口保留进程意外退出，已撤销转发。") from None
            check(worker.is_alive() and relay.live(), "本次受限连接已关闭。代理或路由核验未通过。")
            gate.verify()
            try:
                child.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                pass
        return child.returncode if child.returncode >= 0 else 128 - child.returncode
    finally:
        # Stop existing streams first. Keep the permitted address bound until
        # the child exits, including the grace period before a forced stop.
        try:
            relay.withdraw()
            child = ports.child
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                try:
                    if ports.started:
                        print("NetGuard 已撤销转发并停止本次启动的 Claude Code。", file=sys.stderr)
                except (OSError, ValueError):
                    pass  # The foreground terminal may already be gone.
        finally:
            try:
                ports.close()
            finally:
                relay.close()
                for sig, handler in previous.items():
                    signal.signal(sig, handler)


def launch(target, args):
    check(target in ("desktop", "code"), "未知的启动目标。")
    with contextlib.closing(route_events.Session()) as routes:
        return _launch(target, args, routes)


def _launch(target, args, routes):
    deadline = time.monotonic() + 4
    gate = None
    while True:
        try:
            check(os.geteuid() != 0 and os.getuid() == os.geteuid() == control.console_uid(),
                  "请用安装 NetGuard 的当前桌面用户启动，不要使用 sudo。")
            check(target == "code" or not args, "桌面版不接受额外参数。")
            if gate is None:
                # Keep the same observer across Desktop rechecks and all CLI
                # writes. Do not transfer its descriptor to a client or keeper.
                gate = Gate(target == "code", routes=routes)
            else:
                gate.refresh()  # Retain the original identity, port and exit binding.
            path, before_launch = prepare(gate, target == "code")
            if target == "desktop":
                before_launch(gate)
            break
        except Rechecking:
            remaining = deadline - time.monotonic()
            if target != "desktop" or remaining <= 0:
                raise
            time.sleep(min(.15, remaining))
    if target == "code":
        return supervise(gate, path, args, before_launch)
    check(util.run(["/usr/bin/open", str(path), "--args", "--proxy-server=http://127.0.0.1:%d" % gate.port],
                   timeout=15).returncode == 0, "系统未能打开 Claude。")
    print("启动前已通过核验，已请求打开 Claude。运行期间由原有防护继续监测。")
    return 0


def prepare(gate, code):
    if code:
        check(os.access(SANDBOX, os.X_OK), "此系统缺少进程沙盒，拒绝降级启动。")
        if gate.cfg["claude_cleanup"] == "full":
            check(desktop_running(gate), "当前退出清理策略会结束单独的 Claude Code，请先核验并启动桌面版。")
    else:
        check(str(APP) in gate.cfg["claude_app_paths"], "标准桌面版未加入当前保护范围。")
        check_desktop_idle(gate)
    path = executable(code)
    signed = verify_signature(path, code)

    def check_image():
        check(executable(code) == path and image_stamp(path, code) == signed,
              "核验期间程序已变化，请重试。")

    gate.refresh()
    before_launch = tunnel.check_exit(gate)
    check_image()
    if not code:
        gate.refresh()
        check_desktop_idle(gate)
    return path, partial(before_launch, check_image=check_image)


def main(target, args):
    try:
        return launch(target, args)
    except Refused as exc:
        print("NetGuard 拒绝放行。%s" % exc, file=sys.stderr)
    except Exception:
        # Do not expose proxy diagnostics, prompt arguments or the child's environment.
        print("NetGuard 未能确认保护状态、程序或代理连接。已拒绝放行，请查看概览。", file=sys.stderr)
    return 2
