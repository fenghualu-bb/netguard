"""Explicit, unprivileged launch paths. Never replace Claude, its links or a user's shell."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

from . import claude, control, tunnel, util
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


def verify_signature(path, code):
    identifier = "com.anthropic.claude-code" if code else "com.anthropic.claudefordesktop"
    result = util.run(["/usr/bin/codesign", "--verify", "--strict", "-R=" + REQUIREMENT % identifier,
                       str(path)], timeout=30)
    check(result.returncode == 0, "无法确认 Anthropic 原版签名。请保留已有的启动包装器，不要覆盖它。")


def desktop_running(gate):
    rows = gate.probe.processes()
    check(rows, "无法确认桌面版运行状态。")
    return any(row["uid"] == os.getuid() and
               claude.role(row.get("path") or row["comm"], (), gate.cfg["claude_app_paths"]) == "main"
               for row in rows)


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


def reauthorize(gate, relay, worker, child, previous):
    """An offline child keeps its sandbox and port. No old connection may be reused."""
    relay.revoke()
    worker.join(timeout=1)
    check(not worker.is_alive(), "原转发服务未能停止。")
    warned = False
    while True:
        pending = gate.hold_pending(previous)
        if child.poll() is not None:
            return None
        if pending:
            if not warned:
                print("NetGuard 已撤销旧连接，Claude Code 离线等待新核验。", file=sys.stderr)
                warned = True
            relay.discard(.2)
            continue
        gate.refresh()
        check(gate.last_verified > previous, "没有新的完整核验。")
        tunnel.check_exit(gate)
        replacement = tunnel.Relay(gate, listener=relay.listener)
        replacement.renew()
        relay.discard(0)
        gate.verify()
        if warned:
            print("NetGuard 已重新核验登记出口和受限连接，继续当前会话。", file=sys.stderr)
        return replacement


def supervise(gate, path, args):
    relay = tunnel.Relay(gate)
    child = None
    previous = signal.getsignal(signal.SIGINT)
    try:
        relay.renew()
        command = sandbox(relay.port) + [str(path)] + list(args)
        # Only the foreground CLI handles terminal interrupts. exec resets the caught handler.
        signal.signal(signal.SIGINT, lambda *_: None)
        child = subprocess.Popen(command, env=environment(relay.port, os.environ), close_fds=True)
        while child.poll() is None:
            worker = threading.Thread(target=relay.run, args=(child.pid,), daemon=True)
            worker.start()
            while child.poll() is None:
                verified = gate.last_verified
                try:
                    check(worker.is_alive() and relay.live(), "本次受限连接已关闭。代理或路由核验未通过。")
                    gate.verify()
                except Refused:
                    try:
                        replacement = reauthorize(gate, relay, worker, child, verified)
                    except (Refused, OSError):
                        print("原转发已撤销，未能重新确认端口、路径或完整授权。", file=sys.stderr)
                        raise
                    if replacement is not None:
                        relay = replacement
                    break
                try:
                    child.wait(timeout=0.25)
                except subprocess.TimeoutExpired:
                    pass
        return child.returncode if child.returncode >= 0 else 128 - child.returncode
    finally:
        relay.revoke()
        signal.signal(signal.SIGINT, previous)
        # Never surrender the sandbox's sole permitted port while the child is alive.
        try:
            if child is not None and child.poll() is None:
                print("NetGuard 已撤销转发并停止本次启动的 Claude Code。", file=sys.stderr)
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        finally:
            relay.close()


def launch(target, args):
    deadline = time.monotonic() + 4
    gate = None
    while True:
        try:
            check(os.geteuid() != 0 and os.getuid() == os.geteuid() == control.console_uid(),
                  "请用安装 NetGuard 的当前桌面用户启动，不要使用 sudo。")
            check(target in ("code", "desktop") and (target == "code" or not args), "桌面版不接受额外参数。")
            if gate is None:
                gate = Gate(target == "code")
            else:
                gate.refresh()  # Retain the original identity, port and exit binding.
            path = prepare(gate, target == "code")
            break
        except Rechecking:
            remaining = deadline - time.monotonic()
            if target != "desktop" or remaining <= 0:
                raise
            time.sleep(min(.15, remaining))
    if target == "code":
        return supervise(gate, path, args)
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
        check(not desktop_running(gate), "Claude 已运行。请先用 ⌘Q 退出，再通过此入口启动。")
    path = executable(code)
    before = path.stat()
    verify_signature(path, code)
    gate.refresh()
    tunnel.check_exit(gate)
    check(os.path.samestat(before, executable(code).stat()), "核验期间程序已变化，请重试。")
    if not code:
        gate.refresh()
        check(not desktop_running(gate), "Claude 已由其他入口启动，请退出后重试。")
        gate.verify()
    return path


def main(target, args):
    try:
        return launch(target, args)
    except Refused as exc:
        print("NetGuard 拒绝放行。%s" % exc, file=sys.stderr)
    except Exception:
        # Do not expose proxy diagnostics, prompt arguments or the child's environment.
        print("NetGuard 未能确认保护状态、程序或代理连接。已拒绝放行，请查看概览。", file=sys.stderr)
    return 2
