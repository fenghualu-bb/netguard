"""Automatic updates of NetGuard itself and of the verified ClaudeGuard version (root).

Run by the com.netguard.updater LaunchDaemon every 6 hours (`netguard-updater run`).

NetGuard: only install a verified descendant of the deployed source. Check branch head,
CI and version even on a manual request. On failure attempt restoration from this
installation's backup and distinguish a verified rollback from an inconclusive recovery.

ClaudeGuard: the installed NetGuard carries upstream/claudeguard.json, the version the
upstream workflow verified. A "pkg" pin (mirrored with its SHA-256 into NetGuard's own
GitHub release, so an upstream history rewrite cannot remove it) is installed with
`installer` and checked; a "source" pin means the existing source install is kept as is.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import time
from pathlib import Path

from . import VERSION, notify, paths, policy as guard_policy, strict, util

POLICY = paths.p("update-policy.json")
STATE = paths.p("update-state.json")
WORK = paths.p("updates")
PIN = os.path.join(paths.ROOT, "lib", "upstream", "claudeguard.json")
LAST_BACKUP = paths.p("last-backup")
WATCHDOG_PLIST = Path("/Library/LaunchDaemons/com.netguard.strict.plist")
RECOVERY_COMMAND = Path("/Applications/NetGuard 紧急恢复.command")
API = "https://api.github.com/"
DEFAULT_POLICY = {"enabled": True, "repo": "fenghualu-bb/netguard", "branch": "main", "soak_hours": 24,
                  "workflow": "macOS NetGuard",
                  "jobs": ["Offline tests (system Python 3.9)", "Real pf integration (disposable VM)"],
                  "claudeguard": True}
RELEVANT = ("macos/", ".github/workflows/", ".github/guest-exit/")
ACCEPTANCE_BRANCH = "test/macos-pf-ne-20261217"
MAC_CHECKS = frozenset(DEFAULT_POLICY["jobs"] + ["Native Claude Code and process sandbox (no system extension)"])
DESKTOP_CHECKS = frozenset(("Signed Claude Desktop through FlClash (same-exit VM, partial)",
                           "Upgrade from 1.3.8 and restore on a disposable Mac"))
GUEST_CHECKS = frozenset("pair (%s, %s)" % (runner, mode)
                         for runner in ("macos-15-intel", "ubuntu-24.04")
                         for mode in ("strict", "continuity"))
HEALTH_SECONDS = 150
STRICT_HOLD = "本机已登记固定出口或高级防护状态待核实，暂停通用更新以保留高级防护。"


class UpdateError(RuntimeError):
    pass


class UpdateHeld(UpdateError):
    """An unproven candidate must not reach install.sh, including on a manual update."""


def _pinned():
    """Enrollment survives pause/off. A missing marker alone cannot undo it."""
    if any(os.path.lexists(strict.path(name)) for name in ("target", "required", "fault")):
        return True
    if not os.path.lexists(paths.STATE):
        return False
    snapshot = util.read_json(paths.STATE)
    return isinstance(snapshot, dict) and "strict" in snapshot


def _suspended():
    marker = Path(paths.STATE).with_name("claude-held.json.lock")
    try:
        if marker.is_symlink() or marker.lstat().st_size:
            return True
    except FileNotFoundError:
        pass
    except OSError:
        return True
    return any(os.path.lexists(Path(paths.STATE).with_name("claude-held.json" + suffix))
               for suffix in ("", ".required"))


def _services():
    labels = ("com.netguard.daemon", "com.netguard.control")
    return ("com.netguard.strict",) + labels if _pinned() else labels


# ---------------------------------------------------------------------------- io
def load_policy():
    data = util.read_json(POLICY, None)
    # Only the installer creates a default policy. A missing file is not consent.
    if not isinstance(data, dict) or not {"enabled", "claudeguard", "repo", "branch", "soak_hours"} <= data.keys():
        raise UpdateError("更新设置缺失或不可读，已暂停安装")
    policy = dict(DEFAULT_POLICY, **data)
    if (type(policy["enabled"]) is not bool or type(policy["claudeguard"]) is not bool
            or type(policy["soak_hours"]) is not int or policy["soak_hours"] < 0
            or not isinstance(policy["repo"], str) or not re.fullmatch(r"[\w.-]+/[\w.-]+", policy["repo"])
            or not isinstance(policy["branch"], str) or not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*", policy["branch"])
            or any(x in (".", "..") for x in (policy["repo"] + "/" + policy["branch"]).split("/"))
            or not isinstance(policy["workflow"], str) or not policy["workflow"].strip()
            or not isinstance(policy["jobs"], list) or not policy["jobs"]
            or not all(isinstance(job, str) and job.strip() for job in policy["jobs"])):
        raise UpdateError("更新设置格式异常，已暂停安装")
    return policy


def load_state():
    data = util.read_json(STATE, None)
    state = {"installed": None, "first_seen": {}, "bad": [], "last_check": 0, "last": None,
             "claudeguard_installed": None, "history": []}
    if isinstance(data, dict):
        state.update(data)
    return state


def save_state(state):
    state["history"] = (state.get("history") or [])[-20:]
    util.write_json(STATE, state, mode=0o644)


def run(args, timeout=60, env=None, cwd="/"):
    import subprocess
    base = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C"}
    base.update(env or {})
    return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout, env=base, cwd=cwd)


def github(path, fetch=None):
    """GET from the GitHub API with the system curl (system trust store)."""
    if fetch:
        return fetch(path)
    result = run([paths.CURL, "-q", "-fsS", "--max-time", "25", "-H", "Accept: application/vnd.github+json",
                  "-H", "User-Agent: netguard-updater", API + path], timeout=40)
    if result.returncode != 0:
        raise UpdateError("GitHub API 请求失败：%s" % (result.stderr.strip()[:200] or result.returncode))
    return json.loads(result.stdout)


def download(url, target, timeout=900):
    result = run([paths.CURL, "-q", "-fsSL", "--max-time", str(timeout), "-H", "User-Agent: netguard-updater",
                  "-o", target, url], timeout=timeout + 30)
    if result.returncode != 0:
        raise UpdateError("下载失败：%s" % (result.stderr.strip()[:200] or url))


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def tell(title, message):
    try:
        from .probes import Probes
        from . import config
        notify.send(Probes(config.load()), title, message, key="update-" + title, every=60)
    except Exception:
        pass


# ---------------------------------------------------------------------------- decisions
def ci_passed(policy, sha, fetch=None):
    """Require the exact candidate on both the delivery and disposable-VM branches.

    A merge commit with a new SHA must itself go through the guest jobs. No
    combining jobs from different runs or falling back to an older green run.
    """
    if not full_sha(sha):
        return None
    repo = policy["repo"]
    runs = github("repos/%s/actions/runs?head_sha=%s&event=push&per_page=30" % (repo, sha), fetch)
    required = {
        (ACCEPTANCE_BRANCH, "macOS NetGuard", "macos.yml"): MAC_CHECKS | DESKTOP_CHECKS,
        (ACCEPTANCE_BRANCH, "NetGuard independent exit", "guest-exit.yml"): GUEST_CHECKS,
    }
    delivery = (policy["branch"], policy["workflow"], "macos.yml")
    required[delivery] = required.get(delivery, frozenset()) | MAC_CHECKS | set(policy["jobs"])
    link = None
    for (branch, name, filename), names in required.items():
        matches = [item for item in runs.get("workflow_runs", []) if item.get("head_sha") == sha
                   and item.get("head_branch") == branch and item.get("name") == name
                   and item.get("path") == ".github/workflows/" + filename and item.get("event") == "push"]
        if not matches or any(type(r.get("id")) is not int for r in matches):
            return None
        run = max(matches, key=lambda r: r["id"])
        if run.get("status") != "completed" or run.get("conclusion") != "success":
            return None
        jobs = github("repos/%s/actions/runs/%d/jobs?per_page=100" % (repo, run["id"]), fetch)
        good = {j.get("name") for j in jobs.get("jobs", []) if j.get("conclusion") == "success"
                and j.get("head_sha") == sha and j.get("run_id") == run["id"]}
        if not names <= good:
            return None
        if branch == policy["branch"] and name == policy["workflow"]:
            link = run.get("html_url")
    return link


def full_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{40}", value) is not None


def installed_commit():
    """source.json follows manual installs and rollbacks. The updater cache does not."""
    source = util.read_json(paths.SOURCE, None)
    sha = source.get("commit") if isinstance(source, dict) else None
    return sha if full_sha(sha) else None


def touches_macos(policy, base, sha, fetch=None):
    """A diff alone is insufficient. The target must contain the installed commit."""
    data = github("repos/%s/compare/%s...%s" % (policy["repo"], base, sha), fetch)
    if (not isinstance(data, dict) or data.get("status") != "ahead" or data.get("behind_by") != 0
            or not isinstance(data.get("merge_base_commit"), dict) or data["merge_base_commit"].get("sha") != base
            or not isinstance(data.get("base_commit"), dict) or data["base_commit"].get("sha") != base):
        raise UpdateHeld("无法确认 %s 包含本机提交 %s，保留当前版本" % (policy["branch"], base[:7]))
    files = data.get("files")
    if not isinstance(files, list):
        raise UpdateHeld("缺少变更列表，保留当前版本")
    return len(files) >= 300 or any(f.get(key, "").startswith(RELEVANT)
                                    for f in files for key in ("filename", "previous_filename"))


def branch_head(policy, fetch=None):
    response = github("repos/%s/commits/%s" % (policy["repo"], policy["branch"]), fetch)
    head = response.get("sha") if isinstance(response, dict) else None
    if not full_sha(head):
        raise UpdateHeld("无法确认候选提交，保留当前版本")
    return head


def decide(policy, state, now, fetch=None, force=False):
    """Never infer the deployed revision from the last branch head we observed."""
    installed = installed_commit()
    state["installed"] = installed
    if not installed:
        return "hold", None, "无法确认本机安装提交，保留当前版本"
    try:
        head = branch_head(policy, fetch)
    except UpdateHeld as exc:
        return "hold", None, str(exc)
    if state.get("observed_head") != head:
        state["first_seen"] = {}
        state["observed_head"] = head
    if head == installed:
        return "current", head, "本机与 %s 的提交一致" % policy["branch"]
    if head in state.get("bad", []):
        return "skip", head, "该提交上次更新失败，已跳过重试，请核对保护状态"
    try:
        if not touches_macos(policy, installed, head, fetch):
            return "record", head, "本次无 macOS 相关改动，保留当前版本"
    except UpdateHeld as exc:
        return "hold", head, str(exc)
    first = state.setdefault("first_seen", {}).setdefault(head, now)
    waited = now - first
    if not force and waited < policy["soak_hours"] * 3600:
        return "wait", head, "观察 %s 新版本满 %d 小时后安装（还剩约 %.1f 小时）" % (
            policy["branch"], policy["soak_hours"], (policy["soak_hours"] * 3600 - waited) / 3600)
    if not ci_passed(policy, head, fetch):
        return "wait", head, "该提交的 CI、升级回滚或独立出口验收尚未全部通过"
    if console_uid() is None:
        return "wait", head, "没有用户登录，等登录后再安装（安装需要为桌面用户编译界面）"
    return "install", head, "CI 已通过"


def console_uid():
    try:
        uid = os.stat("/dev/console").st_uid
    except OSError:
        return None
    return uid or None


def version_key(version):
    """Numeric major/minor/patch, followed by dev < stable at the same version."""
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(-dev)?-mac", version)
    if not match:
        raise UpdateHeld("无法识别版本号，保留当前版本")
    return tuple(map(int, match.groups()[:3])) + (not match.group(4),)


def validate_candidate(tree, policy, sha, state):
    """Repeat the volatile checks after download, before executing any candidate code."""
    if _pinned():
        raise UpdateHeld(STRICT_HOLD)
    expected_directory = policy["repo"].split("/")[-1] + "-" + sha
    if not full_sha(sha) or Path(tree).name != expected_directory:
        raise UpdateHeld("源码目录与候选提交不符，取消安装")
    if version_key(version_in(tree)) < version_key(VERSION):
        raise UpdateHeld("目标版本低于本机 %s，已阻止降级" % VERSION)
    if not ci_passed(policy, sha):
        raise UpdateHeld("下载后无法确认该提交的全部虚拟机验收，取消安装")
    if branch_head(policy) != sha or load_policy() != policy:
        raise UpdateHeld("下载期间更新设置或分支已变化，取消本次安装")
    base = installed_commit()
    status = util.read_json(paths.STATUS, {}) or {}
    if (not base or base != state.get("installed") or (status.get("source") or {}).get("commit") != base
            or status.get("version") != VERSION or not guard_policy.fresh(status.get("updated_at"), time.time())
            or status.get("pending") or not console_uid()):
        raise UpdateHeld("后台状态已过期、安装来源变化或正在切换保护，稍后再试")


# ---------------------------------------------------------------------------- install / rollback
def daemon_ok(label):
    result = run([paths.LAUNCHCTL, "print", "system/" + label], timeout=15)
    lines = [line.strip() for line in result.stdout.splitlines()]
    return (result.returncode == 0 and "state = running" in lines and
            any(line.startswith("pid = ") and line[6:].isdigit() and int(line[6:]) > 0 for line in lines))


def health_problem(status, previous, expected_commit, now):
    """Reject a working process that lost protection, or a stale same-version install."""
    if _pinned():
        layer = status.get("strict")
        old = previous.get("strict") or {}
        if (not isinstance(layer, dict) or not layer.get("target")
                or layer.get("mode") not in ("off", "blocked", "paused", "active")
                or not isinstance(old, dict)
                or (old.get("target") and old["target"] != layer["target"])
                or (old.get("mode") in ("blocked", "active") and layer["mode"] not in ("blocked", "active"))
                or (old.get("mode") == "blocked" and layer["mode"] != "blocked")
                or not strict.alive(now)):
            return "固定出口或独立监测未通过核验"
    source = status.get("source") or {}
    if expected_commit and (not isinstance(source, dict) or source.get("commit") != expected_commit):
        return "运行的提交与本次更新不符"
    if previous.get("wanted_killswitch") and not status.get("wanted_killswitch"):
        return "升级后断网保护意外关闭"
    if status.get("wanted_killswitch") and (not status.get("killswitch_complete")
                                            or status.get("active_killswitch") is False):
        return "断网保护规则不完整"
    if not expected_commit and "phase" not in status:
        return None  # legacy status for a version-only check
    guard = status.get("guard") or {}
    if not isinstance(guard, dict) or guard.get("check_error") or status.get("pending"):
        return "后台未完成检查"
    prior = previous.get("guard") or {}
    if prior.get("enabled") and not guard.get("enabled"):
        return "升级后自动防护意外关闭"
    was_blocked = previous.get("claude_block") or previous.get("phase") == "isolated"
    if ((was_blocked and not status.get("claude_block"))
            or (prior.get("lockdown") and not guard.get("lockdown"))):
        return "升级前的隔离或锁定未保留"
    if previous.get("direct") is not None and previous["direct"] != status.get("direct"):
        return "升级后断网策略发生变化"
    phase = status.get("phase")
    if not guard_policy.fresh(status.get("updated_at"), now) or not guard_policy.fresh(guard.get("last_check"), now):
        return "后台检查未更新"
    # A restored 1.3.8 daemon has neither phase nor last_verified.
    if "phase" not in status and status.get("version") == "1.3.8-mac":
        if status.get("wanted_killswitch") and not status.get("active_killswitch"):
            return "旧版断网保护未开启"
        return None
    if prior.get("manual_required") and not guard.get("manual_required"):
        return "手动解锁要求未保留"
    if phase == "off" and not status.get("claude_block") and (
            status.get("wanted_killswitch") is False or guard.get("enabled") is False):
        return None
    if status.get("wanted_killswitch") is True:
        if phase == "isolated" and status.get("claude_block") is True:
            return None
        if (phase == "protected" and status.get("flow_authorized", True) is True
                and guard_policy.fresh(guard.get("last_verified"), now)
                and guard.get("enabled") is True and not status.get("claude_block") and not guard.get("lockdown")):
            return None
    return "新版本未通过保护核验"


def healthy(expected_version, since, read_status=None, sleep=time.sleep, deadline=HEALTH_SECONDS,
            expected_commit=None, previous=None):
    read_status = read_status or (lambda: util.read_json(paths.STATUS, {}) or {})
    end = time.monotonic() + deadline
    reason = "后台没有写出新状态"
    while time.monotonic() < end:
        status = read_status()
        if not isinstance(status, dict) or type(status.get("updated_at")) not in (float, int):
            reason = "状态格式无效"
        elif status["updated_at"] >= since and status.get("version") == expected_version:
            problem = health_problem(status, previous or {}, expected_commit, time.time())
            guard = status.get("guard") or {}
            if problem:
                reason = problem
            elif (expected_commit or "phase" in status) and (
                    guard["last_check"] < since or
                    (status.get("phase") == "protected" and guard["last_verified"] < since)):
                reason = "等待本次安装后的新检查"
            elif not all(daemon_ok(label) for label in _services()):
                reason = "后台服务没有在运行"
            else:
                return True, "新版本 %s 正在运行，规则完整" % expected_version
        elif status.get("version") and status.get("version") != expected_version:
            reason = "运行的仍是 %s，不是 %s" % (status.get("version"), expected_version)
        sleep(5)
    return False, reason


def version_in(tree):
    text = Path(tree, "macos", "netguard", "__init__.py").read_text(encoding="utf-8")
    versions = re.findall(r'''^VERSION[ \t]*=[ \t]*(["'])([^"'\n]+)\1[ \t]*$''', text, re.MULTILINE)
    if len(versions) != 1:
        raise UpdateHeld("无法确认候选版本号，保留当前版本")
    return versions[0][1]


def fetch_tree(policy, sha):
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    os.chmod(WORK, 0o700)
    stage = os.path.join(WORK, "stage-" + sha[:12])
    shutil.rmtree(stage, ignore_errors=True)
    archive = stage + ".tar.gz"
    download("https://codeload.github.com/%s/tar.gz/%s" % (policy["repo"], sha), archive, timeout=300)
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            name = Path(member.name)
            if name.is_absolute() or ".." in name.parts or not (member.isfile() or member.isdir()):
                raise UpdateError("压缩包里有不安全的条目：%s" % member.name)
            member.mode &= 0o755
        tar.extractall(stage)
    os.unlink(archive)
    tops = os.listdir(stage)
    if len(tops) != 1 or not os.path.isfile(os.path.join(stage, tops[0], "macos", "install.sh")):
        raise UpdateError("下载的源码结构不对")
    return os.path.join(stage, tops[0])


def ensure_services():
    ok = True
    for label in _services():
        plist = "/Library/LaunchDaemons/%s.plist" % label
        try:
            # A job may be registered but waiting to restart after a failure.
            if run([paths.LAUNCHCTL, "print", "system/" + label], timeout=15).returncode:
                if run([paths.LAUNCHCTL, "bootstrap", "system", plist], timeout=30).returncode:
                    ok = False
            if run([paths.LAUNCHCTL, "kickstart", "-k", "system/" + label], timeout=30).returncode:
                ok = False
        except Exception:
            ok = False  # still try to bring up the other service
    return ok


def _restore_directory(source, target, bundle=False):
    """Prepare the copy before moving the existing program out of the way."""
    import tempfile
    work = Path(tempfile.mkdtemp(dir=target.parent, prefix=".netguard-restore-"))
    prior = work / "prior"
    try:
        staged = work / target.name
        if bundle:
            if run(["/usr/bin/ditto", str(source), str(staged)], timeout=120).returncode:
                raise UpdateError("界面恢复失败")
            if run(["/usr/bin/codesign", "--verify", "--strict", str(staged)]).returncode:
                raise UpdateError("旧版界面签名核验失败")
        else:
            shutil.copytree(source, staged, symlinks=True)
        if target.exists():
            target.rename(prior)
        try:
            staged.rename(target)
        except OSError:
            if prior.exists():
                prior.rename(target)
            raise
    finally:
        # Never erase the displaced version if both renames failed.
        if not prior.exists() or target.exists():
            shutil.rmtree(work, ignore_errors=True)


def _fresh_backup(since):
    backup = (Path(LAST_BACKUP).read_text().strip() if os.path.exists(LAST_BACKUP) else "")
    fresh = (bool(backup) and os.path.dirname(backup) == os.path.dirname(LAST_BACKUP)
             and os.path.basename(backup).startswith("backup-") and not os.path.islink(backup)
             and not os.path.islink(LAST_BACKUP)
             and not any(Path(backup, part).is_symlink() for part in
                         ("lib", "bin", "source.json", "python-path", "NetGuard.app"))
             and all(Path(backup, part).is_dir() for part in ("lib", "bin"))
             and os.path.getmtime(LAST_BACKUP) >= since)
    return Path(backup) if fresh else None


def _release_files(backup):
    """Only an explicit, trusted absence record authorizes removing a new job."""
    saved = backup / WATCHDOG_PLIST.name
    absent = backup / "strict.absent"
    scripts = (backup / "uninstall.sh", backup / RECOVERY_COMMAND.name)
    if not any(os.path.lexists(f) for f in (*scripts, saved, absent, WATCHDOG_PLIST)):
        return None  # legacy upgrade with no watchdog on either side
    remove = os.path.lexists(absent)
    if remove == os.path.lexists(saved):
        raise UpdateError("备份中的监测服务信息缺失或冲突")
    contents = []
    for file in (*scripts, absent if remove else saved):
        info = file.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or not 0 < info.st_size <= 1024 * 1024):
            raise UpdateError("维护文件备份权限或类型异常")
        contents.append(file.read_text(encoding="utf-8"))
    if remove:
        if contents[2] != "absent-v1\n" or (backup / "lib/netguard/strict.py").exists():
            raise UpdateError("无法确认旧版没有独立监测服务")
        contents[2] = None
    return contents


def _watchdog_loaded():
    result = run([paths.LAUNCHCTL, "print", "system/com.netguard.strict"], timeout=10)
    if result.returncode not in (0, 3, 113):
        raise UpdateError("无法确认独立监测服务状态")
    return result.returncode == 0


def _restore_watchdog(saved, loaded):
    job = "system/com.netguard.strict"
    if loaded:
        if run([paths.LAUNCHCTL, "bootout", job], timeout=15).returncode:
            raise UpdateError("无法停止当前版本的独立监测服务")
        for _ in range(50):
            if not _watchdog_loaded():
                break
            time.sleep(.1)
        else:
            raise UpdateError("独立监测服务仍在运行")
    if saved is None:
        WATCHDOG_PLIST.unlink(missing_ok=True)
    else:
        util.write_text(WATCHDOG_PLIST, saved, mode=0o644)
        if run([paths.LAUNCHCTL, "bootstrap", "system", str(WATCHDOG_PLIST)], timeout=30).returncode or not _watchdog_loaded():
            raise UpdateError("无法恢复原独立监测服务")


def rollback(note, since=0):
    """Serialize with install/recovery and enrollment, including a manual rollback."""
    try:
        maintenance = Path(paths.STATE).with_name("maintenance.lock")
        with util.StateLock(maintenance, timeout=0), util.StateLock(strict.path("admin.lock"), timeout=0):
            return _rollback_locked(note, since)
    except (OSError, util.CommandError, UpdateError, ValueError) as exc:
        return False, "未确认回滚，" + (str(exc) if isinstance(exc, UpdateError) else type(exc).__name__)


def _rollback_locked(note, since):
    if _suspended():
        return False, "有暂停的会话，保留当前程序，待核验恢复后再回滚"
    if _pinned() or os.path.lexists(strict.path("maintenance")):
        return False, STRICT_HOLD
    backup = _fresh_backup(since)
    if not backup:
        ensure_services()
        return False, "未确认回滚，找不到本次有效备份，请核对原版本未受影响"
    files = _release_files(backup)
    if files:
        with util.StateLock(timeout=30):
            current = util.read_json(paths.STATE)
            anchor = Path(paths.ANCHOR_FILE)
            if (_pinned() or not isinstance(current, dict) or current.get("pending") is not None
                    or (anchor.exists() and "ng_strict_" in anchor.read_text(encoding="utf-8"))):
                return False, STRICT_HOLD
            # Old releases consult guard.json separately. An interrupted compatibility
            # export must not turn an active lock into an unlocked legacy session.
            if files[2] is None:
                guard = current.get("guard")
                legacy = util.read_json(paths.GUARD)
                if (not isinstance(guard, dict) or not isinstance(legacy, dict)
                        or any(guard.get(k) is True and legacy.get(k) is not True
                               for k in ("enabled", "lockdown", "manual_required"))):
                    return False, "未确认回滚，旧版无法核对现有锁定"
            rules = run([paths.PFCTL, "-a", paths.ANCHOR, "-sr"], timeout=10)
            if rules.returncode or "ng_strict_" in rules.stdout:
                return False, STRICT_HOLD
            loaded = _watchdog_loaded()
    problem = ""
    try:
        for name in ("lib", "bin"):
            _restore_directory(Path(backup, name), Path(paths.p(name)))
        # Restore release metadata, never a stale lockdown, grant or user configuration.
        for name in ("source.json", "python-path"):
            saved = Path(backup, name)
            if saved.is_file():
                util.write_text(paths.p(name), saved.read_text(encoding="utf-8"))
        app = Path(backup, "NetGuard.app")
        if app.is_dir():
            _restore_directory(app, Path("/Applications/NetGuard.app"), bundle=True)
        if files:
            uninstall, recover, plist = files
            util.write_text(paths.p("uninstall.sh"), uninstall, mode=0o755)
            util.write_text(RECOVERY_COMMAND, recover, mode=0o755)
            _restore_watchdog(plist, loaded)
    except Exception as exc:
        problem = str(exc) if isinstance(exc, UpdateError) else "恢复文件失败（%s）" % type(exc).__name__
    if not ensure_services() or problem:
        return False, "未确认回滚，" + (problem or "后台服务重启失败")
    user = util.read_json(paths.SOURCE, {}) or {}
    try:
        import pwd
        uid = pwd.getpwnam(user.get("user", "")).pw_uid
        target = "gui/%d/com.netguard.menu" % uid
        # A --ci installation never registers a GUI agent.
        if run([paths.LAUNCHCTL, "print", target]).returncode == 0 and \
                run([paths.LAUNCHCTL, "kickstart", "-k", target], timeout=30).returncode:
            return False, "未确认回滚，界面重启失败"
    except (KeyError, TypeError):
        pass
    return True, "已恢复到安装前的版本（%s）" % note


def _recover_install(previous, started, state, reason):
    """A failed update is not proof of a successful rollback."""
    state["_recovery"] = "unconfirmed"
    try:
        # Preserve a lock acquired *after* the initial snapshot as well.
        current = util.read_json(paths.STATE, {}) or {}
        if isinstance(current, dict):
            prior = dict(previous.get("guard") or {})
            active = current.get("guard") or {}
            for key in ("enabled", "lockdown", "manual_required"):
                if isinstance(active, dict) and active.get(key):
                    prior[key] = True
            previous = dict(previous, guard=prior,
                            claude_block=bool(previous.get("claude_block") or current.get("claude_block")))
        commit = (previous.get("source") or {}).get("commit")
        version = previous.get("version")
        changed = os.path.exists(LAST_BACKUP) and os.path.getmtime(LAST_BACKUP) >= started
        if changed:
            backup = _fresh_backup(started)
            saved = util.read_json(backup / "source.json", {}) if backup else {}
            if not commit or not isinstance(saved, dict) or saved.get("commit") != commit:
                return False, "未确认回滚，备份与安装前的版本不符（%s）" % reason
            ok, how = rollback(reason, started)
            if not ok:
                return False, "未确认回滚，%s（%s）" % (reason, how)
        # Without a new backup pointer the installer should have stopped before
        # touching anything. Verify that assumption without restarting services.
        if not commit or not version or (util.read_json(paths.SOURCE, {}) or {}).get("commit") != commit:
            return False, "未确认回滚，旧版来源无法核对（%s）" % reason
        verified, why = healthy(version, time.time(), expected_commit=commit, previous=previous)
        if not verified:
            return False, "未确认回滚，%s（%s）" % (why, reason)
        if not changed:
            state["_recovery"] = "not_changed"
            return False, "原版本仍在运行，未执行回滚（%s）" % reason
        state["_recovery"] = "rolled_back"
        return False, "已恢复到安装前的版本并通过复核（%s）" % reason
    except Exception as exc:
        return False, "未确认回滚，恢复复核异常 %s（%s）" % (type(exc).__name__, reason)


def install_netguard(policy, sha, state, now):
    if _suspended():
        raise UpdateHeld("有暂停的会话，待核验恢复后再安装")
    if _pinned():
        raise UpdateHeld(STRICT_HOLD)
    tree = fetch_tree(policy, sha)
    validate_candidate(tree, policy, sha, state)
    if _suspended():
        raise UpdateHeld("有暂停的会话，待核验恢复后再安装")
    if _pinned():
        raise UpdateHeld(STRICT_HOLD)
    expected = version_in(tree)
    previous = util.read_json(paths.STATUS, {}) or {}
    log = os.path.join(WORK, "install-%s.log" % sha[:12])
    started = time.time()
    warning = ""
    try:
        result = run(["/bin/bash", os.path.join(tree, "macos", "install.sh")], timeout=1800,
                     env={"NETGUARD_FROM_UPDATER": "1", "NETGUARD_UPDATE_REPO": "github:" + policy["repo"],
                          "NETGUARD_UPDATE_COMMIT": sha})
        try:
            with open(log, "w", encoding="utf-8") as stream:
                stream.write(result.stdout + "\n" + result.stderr)
        except OSError:
            warning = "（安装日志写入失败）"
        if result.returncode != 0:
            ok, why = False, "安装脚本失败"
        else:
            # The old daemon can continue writing during a lengthy compilation.
            ok, why = healthy(expected, time.time(), expected_commit=sha, previous=previous)
    except Exception as exc:
        ok, why = False, "安装或自检异常 %s" % type(exc).__name__
    if not ok:
        return _recover_install(previous, started, state, why + warning)
    shutil.rmtree(os.path.dirname(tree), ignore_errors=True)
    return True, why + warning


def update_netguard(policy, state, now, force=False, fetch=None, installer=None):
    action, sha, note = decide(policy, state, now, fetch, force)
    result = {"action": action, "commit": sha, "note": note, "at": int(now)}
    if action == "install":
        state.pop("_recovery", None)
        try:
            ok, why = (installer or install_netguard)(policy, sha, state, now)
        except UpdateHeld as exc:
            return dict(result, action="hold", note=str(exc))
        recovery = state.pop("_recovery", "unconfirmed")
        result.update(ok=ok, note=why)
        if ok:
            state["installed"] = sha
            state.setdefault("history", []).append({"at": int(now), "commit": sha, "result": "installed"})
            tell("NetGuard 已自动更新", "已安装 %s：%s" % (sha[:7], why))
        else:
            state.setdefault("bad", []).append(sha)
            state["bad"] = state["bad"][-20:]
            result["recovery"] = recovery
            state.setdefault("history", []).append({"at": int(now), "commit": sha, "result": recovery})
            title = {"rolled_back": "NetGuard 更新未成功，已回滚", "not_changed": "更新未完成，保留原版本"}
            tell(title.get(recovery, "更新失败，未确认回滚，请检查保护状态"), why[:180])
    return result


# ---------------------------------------------------------------------------- ClaudeGuard
def claudeguard_running(read_state=None):
    from .probes import Probes
    from . import config
    info = (read_state or (lambda: Probes(config.load()).claudeguard()))()
    return bool(info.get("installed") and info.get("fresh") and info.get("helper_loaded"))


def follow_claudeguard(policy, state, now, pin_path=PIN, installer=None, running=claudeguard_running,
                       sleep=time.sleep):
    from . import pkgtrust
    import subprocess
    import tempfile
    if not policy.get("claudeguard"):
        return {"action": "off", "note": "未启用"}
    pin = util.read_json(pin_path, None) if pkgtrust.protected(pin_path) else None
    if isinstance(pin, dict) and pin.get("kind") == "source":
        return {"action": "keep", "version": pin.get("version"), "note": "已验证版本是源码安装，保持现状"}
    if (not isinstance(pin, dict) or pin.get("kind") != "pkg"
            or not pkgtrust.trusted(pin, state.get("claudeguard_installed"))):
        return {"action": "hold", "note": "ClaudeGuard 版本、签名来源或文件权限未通过核验，暂停安装"}
    version = pin["version"]
    if state.get("claudeguard_installed") == version:
        return {"action": "current", "version": version, "note": "已是已验证版本"}
    if version in (state.get("claudeguard_bad") or []):
        return {"action": "skip", "version": version, "note": "这个版本安装后没能正常运行，已停止重试"}
    try:
        if installer is None:
            os.makedirs(WORK, mode=0o700, exist_ok=True)
            if not pkgtrust.protected(WORK, folder=True):
                raise UpdateError("更新目录权限异常")
            with tempfile.TemporaryDirectory(dir=WORK) as tmp:
                target = os.path.join(tmp, "ClaudeGuard.pkg")
                download(pin["url"], target)
                if sha256(target) != pin["sha256"]:
                    raise UpdateError("ClaudeGuard 安装包的哈希不符，拒绝安装")
                if not pkgtrust.signed(target, pin["installer_team_id"], run):
                    raise UpdateError("ClaudeGuard 安装包签名或发布者核验失败")
                if (not pkgtrust.protected(pin_path) or util.read_json(pin_path) != pin
                        or sha256(target) != pin["sha256"]):
                    raise UpdateError("核验期间 ClaudeGuard 安装来源发生变化")
                result = run(["/usr/sbin/installer", "-pkg", target, "-target", "/"], timeout=900)
                if result.returncode != 0:
                    raise UpdateError("installer 失败：%s" % (result.stderr or result.stdout).strip()[-200:])
        else:
            installer(pin)
    except (UpdateError, KeyError, OSError, subprocess.SubprocessError) as exc:
        state.setdefault("claudeguard_bad", []).append(version)
        tell("ClaudeGuard 自动升级失败", str(exc)[:180])
        return {"action": "failed", "version": version, "note": str(exc)}
    for _ in range(24):
        if running():
            state["claudeguard_installed"] = version
            tell("ClaudeGuard 已升级", "已升级到已验证版本 %s" % version)
            return {"action": "installed", "version": version, "note": "已升级并正在运行"}
        sleep(5)
    state.setdefault("claudeguard_bad", []).append(version)
    tell("ClaudeGuard 升级后没有正常运行", "版本 %s；NetGuard 会报告 ClaudeGuard 的状态" % version)
    return {"action": "failed", "version": version, "note": "升级后 2 分钟内没有正常运行"}


# ---------------------------------------------------------------------------- entry
@contextlib.contextmanager
def update_lock():
    os.makedirs(WORK, mode=0o700, exist_ok=True)
    with open(os.path.join(WORK, ".lock"), "a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield True


def run_once(force=False):
    try:
        with update_lock() as acquired:
            if not acquired:
                return {"netguard": {"action": "busy", "note": "另一次更新正在进行"}}
            # The enrollment command holds this same lock through its write.
            # Do not contact either upstream while the custom build is pinned.
            if _pinned():
                return {"netguard": {"action": "hold", "strict": True, "note": STRICT_HOLD}}
            return _run_locked(load_policy(), force)
    except (UpdateError, OSError) as exc:
        return {"netguard": {"action": "error", "note": str(exc)[:300]}}


def _run_locked(policy, force):
    state = load_state()
    now = time.time()
    out = {}
    if not policy["enabled"] and not force:
        out["netguard"] = {"action": "off", "note": "自动更新已关闭"}
    else:
        try:
            out["netguard"] = update_netguard(policy, state, now, force=force)
        except Exception as exc:
            out["netguard"] = {"action": "error", "note": str(exc)[:300], "at": int(now)}
    if policy["enabled"] and (out["netguard"].get("action") in ("current", "wait", "record", "skip")
                              or out["netguard"].get("ok")):
        try:
            out["claudeguard"] = follow_claudeguard(policy, state, now)
        except Exception as exc:
            out["claudeguard"] = {"action": "error", "note": str(exc)[:300]}
    state["last_check"] = int(now)
    state["last"] = out
    save_state(state)
    util.log("自动更新：%s" % json.dumps(out, ensure_ascii=False)[:400], "update")
    return out


def set_enabled(enabled):
    with update_lock() as acquired:
        if not acquired:
            raise UpdateError("更新正在进行，设置未修改，请稍后再试")
        if enabled and _pinned():
            raise UpdateHeld(STRICT_HOLD)
        policy = load_policy()
        policy["enabled"] = bool(enabled)
        util.write_json(POLICY, policy, mode=0o644)
        return policy


def summary():
    """For status.json and the workbench (readable without root)."""
    state = load_state()
    if _pinned():
        return {"enabled": False, "installed": installed_commit(), "policy_error": STRICT_HOLD}
    try:
        policy = load_policy()
    except UpdateError as exc:
        return {"enabled": False, "installed": installed_commit(), "policy_error": str(exc)}
    return {"enabled": policy["enabled"], "installed": installed_commit(), "branch": policy["branch"],
            "last_check": state.get("last_check"),
            "last": state.get("last"), "soak_hours": policy["soak_hours"],
            "claudeguard_installed": state.get("claudeguard_installed")}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command = argv[0] if argv else "run"
    if command == "status":
        print(json.dumps(summary(), ensure_ascii=False, indent=2))
        return 0
    if os.geteuid() != 0:
        print("需要管理员权限：sudo /Library/NetGuard/bin/netguard update %s" % command, file=sys.stderr)
        return 2
    if command in ("run", "check", "now"):
        result = run_once(force=command == "now")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if result.get("netguard", {}).get("strict"):
            return 0 if command == "run" else 1
        return int(any(step.get("action") in ("failed", "error", "busy") or step.get("ok") is False
                       for step in result.values()))
    if command in ("enable", "disable"):
        try:
            set_enabled(command == "enable")
        except (OSError, UpdateError) as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print("自动更新已%s。" % ("开启" if command == "enable" else "关闭"))
        return 0
    print("用法：netguard update status|check|now|enable|disable", file=sys.stderr)
    return 2
