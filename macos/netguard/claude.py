"""One engine that finds every Claude process, used for isolation and for cleanup after quit.

macOS pf cannot filter by program, so isolation means: every Claude process found is
terminated, and the daemon keeps terminating relaunches every 0.25 seconds until the
isolation is lifted (Windows uses a per-program WFP block for the same purpose).

Identification (merged from ClaudeExitGuard): the executable path as the kernel reports
it, never command-line text, plus the real process tree. Children that Claude starts
(shells, node/python MCP servers, dev servers) are followed, and stay tracked even after
they are re-parented to launchd when their Claude parent exits.

Cleanup after quit (also from ClaudeExitGuard): when Claude Desktop is no longer running,
processes it left behind are ended with SIGTERM, then SIGKILL; with the "full" policy a
stand-alone Claude Code is ended too. Every signal re-checks pid, start time and path.
"""
from collections import deque
import errno
import os
import re
import signal
import threading
import time

from . import procs as procs_mod

# Names resolved through FlClash while Claude is isolated. With fake-ip DNS each name gets
# its own address in the TUN range; those addresses are refused through the TUN.
# Unlisted subdomains are not covered (ClaudeGuard's hosts block is the backstop).
DOMAINS = (
    "claude.ai", "www.claude.ai", "app.claude.ai", "api.claude.ai", "auth.claude.ai",
    "assets.claude.ai", "a-cdn.claude.ai", "a-api.claude.ai", "console.claude.ai", "status.claude.ai",
    "claude.com", "www.claude.com", "app.claude.com", "api.claude.com", "auth.claude.com",
    "console.claude.com", "code.claude.com", "docs.claude.com", "support.claude.com",
    "platform.claude.com", "status.claude.com",
    "claude.usercontent.com",
    "anthropic.com", "www.anthropic.com", "api.anthropic.com", "console.anthropic.com",
    "statsig.anthropic.com", "a-api.anthropic.com", "a-cdn.anthropic.com", "assets.anthropic.com",
    "desktop-app-updates.anthropic.com", "docs.anthropic.com", "support.anthropic.com",
    "status.anthropic.com", "events.anthropic.com", "feedback.anthropic.com",
    "anthropic.ai", "www.anthropic.ai", "api.anthropic.ai",
)

# Direct mode. MAIN_HOSTS must resolve inside Anthropic's ranges (checked every 10 minutes;
# otherwise the browser could open Claude with the real IP). AUX_HOSTS are Claude's other
# hosts (assets, CDN, user content, telemetry): their real addresses go into the ng_direct
# table. Status pages and anthropic.ai are left out on purpose: they sit on shared CloudFront
# / AWS addresses, so blocking them would also block unrelated sites.
MAIN_HOSTS = ("claude.ai", "www.claude.ai", "claude.com", "www.claude.com", "anthropic.com",
              "www.anthropic.com", "api.anthropic.com", "console.anthropic.com", "platform.claude.com",
              "code.claude.com")
AUX_HOSTS = ("assets.claude.ai", "a-cdn.claude.ai", "a-api.claude.ai", "app.claude.ai", "api.claude.ai",
             "auth.claude.ai", "a-cdn.anthropic.com", "a-api.anthropic.com", "assets.anthropic.com",
             "claude.usercontent.com", "statsig.anthropic.com", "events.anthropic.com",
             "feedback.anthropic.com", "desktop-app-updates.anthropic.com")

# Installed locations of the guards themselves; never a target, even as a Claude child.
GUARD_PATHS = ("/ClaudeExitGuard.app/", "/ClaudeGuard.app/", "/NetGuard.app/",
               "/.local/share/ClaudeGuard/", "/Library/NetGuard/")
INTERPRETERS = ("python", "node", "bun", "bash", "sh", "zsh", "dash", "perl", "ruby", "osascript")
SCRIPT_RUNTIMES = ("node", "nodejs", "bun")
SHIPIT = "/com.anthropic.claudefordesktop.ShipIt/"
USER_APP = re.compile(r"^/Users/[^/]+/Applications/Claude\.app/")
CLI_FRAGMENTS = ("/.local/share/claude/versions/", "/.claude/local/", "/Caskroom/claude-code/",
                 "/node_modules/@anthropic-ai/claude-code/")

DESKTOP_ROLES = ("main", "helper", "updater")
CLEANUP_POLICIES = ("full", "desktop", "off")
CLEANUP_DEBOUNCE = 2.0   # Claude must stay quit this long (helpers exit on their own first)
TERM_GRACE = 1.0         # SIGTERM, then SIGKILL after this
KILL_CONFIRM = 3.0       # after SIGKILL, give up and report failure after this
RETRY_FAILED = 30.0      # a process that could not be ended is retried this rarely
ROOTS_EVERY = 60.0       # re-discover installed Claude Desktop bundles
ROLE_NAMES = {"main": "Claude 桌面版", "helper": "Claude 辅助进程", "updater": "Claude 更新程序",
              "cli": "Claude Code", "descendant": "Claude 启动的子进程"}


INLINE_FLAGS = ("-c", "-e", "-m", "-p", "--eval", "--print")
NODE_OPTIONS_WITH_VALUE = ("-r", "--require", "--loader", "--experimental-loader", "--import",
                           "--conditions", "-C", "--env-file", "--env-file-if-exists")


def _claude_script(argv):
    """Match the JS entry point only. Script arguments and inline source are user data."""
    args = iter(argv[1:])
    for arg in args:
        if arg in INLINE_FLAGS or arg == "-" or arg.startswith(("--eval=", "--print=", "-e", "-p")):
            return False
        if arg in NODE_OPTIONS_WITH_VALUE:
            next(args, None)
            continue
        if arg == "--":
            arg = next(args, "")
        elif arg.startswith("-"):
            continue
        return "/node_modules/@anthropic-ai/claude-code/" in "/" + os.path.normpath(arg)
    return False


def _program(path, argv):
    """The executable, plus the script file an interpreter runs. User arguments never count.

    `zsh -c "<command>"` (how Claude Code runs every shell command) and `python -m x` run
    text, not a script file: that text is the user's, so it never identifies the program.
    """
    found = [path]
    if os.path.basename(path).lower().startswith(INTERPRETERS):
        for token in argv[1:]:
            if token in INLINE_FLAGS:
                break
            if not token.startswith("-"):
                if token.startswith("/"):
                    found.append(token)
                break
    return found


def excluded(path, argv=()):
    return any(g in p for p in _program(path, list(argv)) for g in GUARD_PATHS)


def role(path, argv, roots):
    """main / helper / updater / cli, or None. `roots` are Claude Desktop bundle paths."""
    path = path or ""
    if excluded(path, argv):
        return None
    if SHIPIT in path:
        return "updater"
    for root in roots:
        if path.startswith(root + "/"):
            if os.path.basename(path) == "ShipIt":
                return "updater"
            return "main" if os.path.dirname(path) == root + "/Contents/MacOS" else "helper"
    if USER_APP.match(path):
        return "helper"
    # A downloaded copy or an App Translocation mount need not live in
    # /Applications. Match its main and embedded helpers even after reparenting.
    if path.endswith("/Claude.app/Contents/MacOS/Claude"):
        return "main"
    if "/Claude.app/Contents/Frameworks/" in path:
        name = os.path.basename(path)
        if name == "ShipIt":
            return "updater"
        if name.startswith("Claude Helper") and path.endswith("/%s.app/Contents/MacOS/%s" % (name, name)):
            return "helper"
    if path.startswith("/Users/") and "/Library/Application Support/Claude/" in path:
        return "helper"  # Desktop-managed binaries, e.g. its built-in Claude Code
    if any(f in path for f in CLI_FRAGMENTS) or os.path.basename(path) == "claude":
        return "cli"
    if os.path.basename(path).lower() in SCRIPT_RUNTIMES and _claude_script(argv):
        return "cli"
    return None


def is_claude(comm, args, cfg):
    """Compatibility helper: one process given as ps-style comm and args text."""
    comm = comm or ""
    argv = (args or "").split()
    path = comm if comm.startswith("/") else (argv[0] if argv and argv[0].startswith("/") else comm)
    roots = [a.rstrip("/") for a in cfg["claude_app_paths"]]
    return role(path, argv, roots) is not None


def identity(row):
    return (row["pid"], row.get("start"), row["path"])


class Engine:
    """Classifies the process table and ends Claude processes. Thread-safe."""

    def __init__(self, cfg, snapshot=None, args_of=None, sender=None, clock=time.monotonic,
                 roots=None, own_pid=os.getpid, store=None):
        self.cfg = cfg
        self.snapshot = snapshot or procs_mod.snapshot
        self.args_of = args_of or procs_mod.arguments
        self.sender = sender or procs_mod.signal_if_same
        self.clock = clock
        self.roots_provider = roots or (lambda: [a.rstrip("/") for a in self.cfg["claude_app_paths"]])
        self.own_pid = own_pid
        self.lock = threading.RLock()
        self.tracked = {}        # identity -> origin ("desktop" / "cli")
        self.args_cache = {}
        self.residual_since = None
        self.attempts = {}       # identity -> {"row", "origin", "role", "term_at", "kill_at"}
        self.skip_until = {}     # identity -> clock() before which a failed target is not retried
        self._roots = None
        self._roots_at = 0
        self.batch = {"cleaned": [], "failed": []}
        self.last_cleanup = None
        self.isolation_failures = 0
        self._last_desktops = None
        self._frozen_desktops = None
        self._last_cli = set()
        self.last = {"main_running": False, "entries": [], "at": 0}
        # Which processes Claude started is known only while their parent lives. Persisting the
        # tracked identities lets a restarted daemon (an upgrade) still recognise children that
        # were re-parented to launchd. pid + start time + path rule out a reused pid.
        self.store = store
        self._saved = None
        self._load()

    # ---------------------------------------------------------------- persistence
    def _load(self):
        if not self.store:
            return
        from . import util
        data = util.read_json(self.store, None)
        if not isinstance(data, list):
            return
        for item in data:
            try:
                start = item["start"]
                key = (int(item["pid"]), (int(start[0]), int(start[1])), str(item["path"]))
                origin = item["origin"] if item["origin"] in ("desktop", "cli") else "desktop"
            except (KeyError, TypeError, ValueError, IndexError):
                continue
            self.tracked[key] = origin
        self._saved = set(self.tracked)

    def _persist(self):
        """Write the tracked identities when the set changed (root-only file)."""
        if not self.store:
            return
        keys = set(k for k in self.tracked if k[1] is not None)
        if keys == self._saved:
            return
        from . import util
        try:
            util.write_json(self.store, [{"pid": k[0], "start": list(k[1]), "path": k[2], "origin": self.tracked[k]}
                                         for k in sorted(keys)], mode=0o600)
            self._saved = keys
        except OSError:
            pass

    # ---------------------------------------------------------------- classify
    def _argv(self, row):
        key = identity(row)
        if key in self.args_cache:
            return self.args_cache[key]
        args = self.args_of(row["pid"])
        # KERN_PROCARGS2 can fail transiently at exec. Retry next scan.
        if args and procs_mod.valid_start(row.get("start")):
            self.args_cache[key] = args
        return args

    def roots(self):
        now = self.clock()
        if self._roots is None or now - self._roots_at >= ROOTS_EVERY:
            try:
                self._roots = sorted(set(r.rstrip("/") for r in self.roots_provider()))
            except Exception:
                self._roots = self._roots or [a.rstrip("/") for a in self.cfg["claude_app_paths"]]
            self._roots_at = now
        return self._roots

    def classify(self, rows=None):
        rows = self.snapshot() if rows is None else rows
        roots = self.roots()
        own = self.own_pid()
        live, found, children = set(), {}, {}
        for row in rows:
            if row["pid"] <= 1 or row["pid"] == own:
                continue
            key = identity(row)
            live.add(key)
            base = os.path.basename(row["path"]).lower()
            argv = self._argv(row) if base in SCRIPT_RUNTIMES else []
            kind = role(row["path"], argv, roots)
            if kind:
                found[key] = {"row": row, "role": kind, "origin": "cli" if kind == "cli" else "desktop"}
            elif key in self.tracked and procs_mod.valid_start(row.get("start")):
                found[key] = {"row": row, "role": "descendant", "origin": self.tracked[key]}
            elif row["ppid"] > 1:
                children.setdefault(row["ppid"], []).append((key, row))
        self.tracked = {k: v for k, v in self.tracked.items() if k in live}
        self.args_cache = {k: v for k, v in self.args_cache.items() if k in live}
        self._follow_children(found, children)
        for key, entry in found.items():
            if procs_mod.valid_start(key[1]):
                self.tracked[key] = entry["origin"]
        self._persist()
        entries = sorted(found.values(), key=lambda e: e["row"]["pid"])
        self.last = {"main_running": any(e["role"] == "main" for e in entries), "entries": entries,
                     "at": time.time()}
        return self.last

    def _follow_children(self, found, children):
        """Visit each parent once, including when a child precedes it in the snapshot."""
        pending = deque(found.values())
        while pending:
            parent = pending.popleft()
            for key, row in children.pop(parent["row"]["pid"], ()):
                if row["uid"] != parent["row"]["uid"] or key in found:
                    continue
                # The kernel table is not atomic. A former parent PID can
                # have been recycled by the time we read the parent's row.
                parent_start, child_start = parent["row"].get("start"), row.get("start")
                if (not procs_mod.valid_start(parent_start) or not procs_mod.valid_start(child_start)
                        or parent_start > child_start):
                    continue
                argv = self._argv(row) if os.path.basename(row["path"]).lower().startswith(INTERPRETERS) else ()
                if excluded(row["path"], argv):
                    continue
                entry = {"row": row, "role": "descendant", "origin": parent["origin"]}
                found[key] = entry
                pending.append(entry)

    # ---------------------------------------------------------------- isolation
    def isolation_clear(self):
        """Recheck the live table before release. Never signal or trust cached counts."""
        with self.lock:
            try:
                rows = self.snapshot()
                if not rows:
                    raise OSError("empty process table")
                return not self.classify(rows)["entries"]
            except Exception:
                # Keep prior entries for diagnostics but invalidate the timestamp.
                self.last["at"] = 0
                return False

    def reset_continuity(self):
        """Clear the in-memory session boundary when normal operation resumes."""
        with self.lock:
            self._frozen_desktops = None
            self._last_desktops = None
            self._last_cli.clear()

    @staticmethod
    def _desktops(entries, uid):
        return {identity(e["row"]) for e in entries
                if e["role"] == "main" and e["row"]["uid"] == uid
                and procs_mod.valid_start(e["row"].get("start"))}

    def _continuity_targets(self, console_uid, reviewing=False):
        rows = self.snapshot()
        if not rows:
            raise OSError("empty process table")
        entries = self.classify(rows)["entries"]
        current = self._desktops(entries, console_uid)
        if self._frozen_desktops is None:
            # A verified empty inventory is different from a cold start.
            self._frozen_desktops = current if self._last_desktops is None else self._last_desktops
        self._frozen_desktops.intersection_update(current)
        allowed = set(self._frozen_desktops)
        # Only a short, in-flight cross-check may preserve a CLI already
        # observed on the healthy path. Do not adopt a new or recycled PID.
        if reviewing:
            self._last_cli.intersection_update(self._cli_roots(entries, console_uid))
            allowed.update(self._last_cli)
        else:
            self._last_cli.clear()
        children = {}
        for entry in entries:
            row = entry["row"]
            if (entry["role"] not in ("main", "updater") and row["uid"] == console_uid
                    and procs_mod.valid_start(row.get("start"))):
                children.setdefault(row["ppid"], []).append(identity(row))
        # Only live links count. A helper or CLI with a desktop-looking path
        # cannot claim the existing session without being part of its tree.
        pending = deque(allowed)
        while pending:
            pid, start, _ = pending.popleft()
            for child in children.pop(pid, ()):
                if child[1] >= start and child not in allowed:
                    allowed.add(child)
                    pending.append(child)
        return [e for e in entries if identity(e["row"]) not in allowed]

    @staticmethod
    def _cli_roots(entries, uid):
        return {identity(e["row"]) for e in entries if e["role"] == "cli"
                and e["row"]["uid"] == uid and procs_mod.valid_start(e["row"].get("start"))}

    def continuity_step(self, console_uid, *, reviewing=False):
        """Keep only the original live desktop trees while exit checks are pending."""
        with self.lock:
            try:
                if type(console_uid) is not int or console_uid <= 0:
                    raise OSError("console user unavailable")
                return self._end_targets(lambda: self._continuity_targets(console_uid, reviewing))
            except Exception:
                self.isolation_failures = 1
                self.last["at"] = 0
                raise

    def isolate_now(self):
        """End known targets, catch immediate relaunches, then publish observed survivors."""
        with self.lock:
            self.reset_continuity()
            return self._end_targets(lambda: self.classify()["entries"])

    def _end_targets(self, targets):
        entries = targets()
        self.attempts.clear()
        self.residual_since = None
        killed = 0
        attempted = set()
        # Bound work even when a launcher continuously respawns Claude.
        # A successful signal is not proof of exit. Only a fresh snapshot
        # can clear a survivor; later enforcer ticks retry any remaining PID.
        for _ in range(2):
            if not entries:
                break
            for entry in entries:
                row = entry["row"]
                key = identity(row)
                if key in attempted or not procs_mod.valid_start(row.get("start")):
                    continue
                attempted.add(key)
                try:
                    result = self.sender(row, signal.SIGKILL)
                except OSError:
                    continue
                if result == 0:
                    killed += 1
            entries = targets()
        self.isolation_failures = len(entries)
        return killed

    # ---------------------------------------------------------------- cleanup after quit
    def cleanup_step(self, console_uid):
        """One pass of cleanup after Claude Desktop quit. Returns a finished batch or None.

        Only the console user's processes are touched; the updater is left alone so a
        Claude update installed on quit is never interrupted.
        """
        with self.lock:
            now = self.clock()
            policy = self.cfg.get("claude_cleanup", "full")
            self.reset_continuity()
            view = self.classify()
            self._last_desktops = self._desktops(view["entries"], console_uid)
            self._last_cli = self._cli_roots(view["entries"], console_uid)
            if policy == "off" or view["main_running"] or console_uid is None:
                self.attempts.clear()
                self.residual_since = None
                self.batch = {"cleaned": [], "failed": []}
                return None
            live = {identity(e["row"]): e for e in view["entries"]}
            self.skip_until = {k: t for k, t in self.skip_until.items() if k in live and t > now}
            targets = [e for e in view["entries"]
                       if e["row"]["uid"] == console_uid and e["role"] != "updater"
                       and (e["origin"] == "desktop" or policy == "full")
                       and identity(e["row"]) not in self.skip_until]
            for key, attempt in list(self.attempts.items()):
                if key not in live:
                    self.batch["cleaned"].append(attempt)
                    del self.attempts[key]
            if not targets and not self.attempts:
                self.residual_since = None
                return self._finish_batch()
            if self.residual_since is None:
                self.residual_since = now
            if now - self.residual_since < CLEANUP_DEBOUNCE:
                return None
            # Claude may have been reopened while we decided: look once more before signalling.
            if any(e["role"] == "main" for e in self.classify()["entries"]):
                self.attempts.clear()
                self.residual_since = None
                return None
            for entry in targets:
                key = identity(entry["row"])
                if key in self.attempts or key in self.skip_until:
                    continue
                result = self.sender(entry["row"], signal.SIGTERM)
                if result == 0:
                    self.attempts[key] = dict(entry, term_at=now, kill_at=None)
                elif result != errno.ESRCH:  # ESRCH: already gone or replaced
                    self.batch["failed"].append(dict(entry, error=result))
                    self.skip_until[key] = now + RETRY_FAILED
            for key, attempt in list(self.attempts.items()):
                if attempt["kill_at"] is None and now - attempt["term_at"] >= TERM_GRACE:
                    result = self.sender(attempt["row"], signal.SIGKILL)
                    if result in (0, errno.ESRCH):
                        attempt["kill_at"] = now
                    else:
                        self.batch["failed"].append(dict(attempt, error=result))
                        self.skip_until[key] = now + RETRY_FAILED
                        del self.attempts[key]
                elif attempt["kill_at"] is not None and now - attempt["kill_at"] >= KILL_CONFIRM:
                    self.batch["failed"].append(dict(attempt, error=None))
                    self.skip_until[key] = now + RETRY_FAILED
                    del self.attempts[key]
            return None if self.attempts else self._finish_batch()

    def _finish_batch(self):
        batch, self.batch = self.batch, {"cleaned": [], "failed": []}
        if not batch["cleaned"] and not batch["failed"]:
            return None
        self.residual_since = None
        result = {"at": time.time(), "cleaned": [self.describe(a) for a in batch["cleaned"]],
                  "failed": [self.describe(a) for a in batch["failed"]]}
        self.last_cleanup = result
        return result

    # ---------------------------------------------------------------- status
    @staticmethod
    def describe(entry):
        row = entry["row"]
        return {"pid": row["pid"], "name": os.path.basename(row["path"]), "role": entry["role"],
                "origin": entry["origin"], "path": row["path"]}

    def status(self, limit=60):
        with self.lock:
            entries = self.last["entries"]
            return {"main_running": self.last["main_running"], "count": len(entries),
                    "processes": [self.describe(e) for e in entries[:limit]],
                    "checked_at": int(self.last["at"]), "policy": self.cfg.get("claude_cleanup", "full"),
                    "cleaning": len(self.attempts), "last_cleanup": self.last_cleanup}


def summarize(names):
    """'Claude Helper ×3、zsh ×2' for notifications."""
    counts = {}
    for name in names:
        counts[name] = counts.get(name, 0) + 1
    return "、".join("%s ×%d" % (n, c) if c > 1 else n for n, c in sorted(counts.items(), key=lambda x: -x[1]))
