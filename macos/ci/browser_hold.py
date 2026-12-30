"""A clean, logged-out Chrome in a disposable GitHub macOS guest.

Two guest-only loopback aliases stand in for a fake-IP destination and an
unrelated site. Each action gets a previously undisclosed, distinct TCP port.
No proxy, account, browser history, external URL or remote debugger is used.
"""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import pwd
from queue import Empty, Queue
from socketserver import TCPServer
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


PAGE = b"""<!doctype html><meta charset=utf-8>
<title>Network isolation fixture</title><textarea id=draft></textarea>
<script>
(async () => {
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)),
                       byte => byte.toString(16).padStart(2, '0')).join('');
  const draft = document.getElementById('draft');
  draft.value = id;
  const opts = {cache:'no-store', credentials:'omit', redirect:'error'};
  for (const step of ['before', 'blocked', 'after']) {
    const url = await (await fetch('/next/' + step, opts)).text();
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), 3500);
    let result;
    try {
      const response = await fetch(url, {...opts, signal:abort.signal});
      result = response.ok && (await response.text()) === step ? 'ok' : 'wrong';
    } catch (error) {
      result = 'unreachable';
    } finally {
      clearTimeout(timer);
    }
    const intact = document.getElementById('draft') === draft && draft.value === id;
    await fetch('/result/' + [step, result, intact ? id : 'lost'].join('/'), opts);
  }
})().catch(() => fetch('/result/fixture/failure/invalid', {credentials:'omit'}));
</script>"""


class Receiver(ThreadingHTTPServer):
    # Avoid filling the small default accept queue with speculative Chrome connections.
    request_queue_size = 32

    def __init__(self, address, step=None):
        self.step = step
        self.accepted = []
        self.hits = []
        self.commands = Queue()
        self.reports = Queue()
        super().__init__((address, 0), Handler)

    def server_bind(self):
        # HTTPServer.server_bind would issue an unnecessary reverse lookup.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def get_request(self):
        peer, address = super().get_request()
        self.accepted.append(address)
        peer.settimeout(10)
        return peer, address


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        s = self.server
        s.hits.append(self.path)
        media = "text/plain"
        if s.step:
            if self.path != "/probe/" + s.step:
                return self.send_error(404)
            payload = s.step.encode()
        elif self.path == "/":
            payload, media = PAGE, "text/html"
        elif self.path.startswith("/next/"):
            try:
                step, url = s.commands.get(timeout=30)
            except Empty:
                return self.send_error(408)
            if self.path != "/next/" + step:
                return self.send_error(409)
            payload = url.encode()
        elif self.path.startswith("/result/"):
            s.reports.put(self.path.split("/")[2:])
            payload = b"ack"
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True


def close_browser(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)


def main():
    if not (__debug__ and sys.platform == "darwin" and os.geteuid() == 0
            and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("GITHUB_RUN_ID")
            and not os.path.lexists("/Library/NetGuard")
            and not os.path.lexists("/Library/LaunchDaemons/com.netguard.daemon.plist")
            and not os.path.lexists("/Applications/NetGuard.app")):
        raise SystemExit("Only for an empty disposable macOS integration guest")
    user = pwd.getpwnam(os.environ["SUDO_USER"])
    assert user.pw_name == "runner" and user.pw_uid and user.pw_gid
    src = Path(__file__).resolve().parents[1]
    assert src == Path(os.environ["GITHUB_WORKSPACE"]).resolve() / "macos"
    sys.path.insert(0, str(src))
    from netguard import config, paths, pfrules, probes, procs, util

    chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    assert chrome.is_file()
    pf = pfrules.PF()
    cfg = config.validate({})
    probe = probes.Probes(cfg)
    assert not pf.anchor_rules().strip()

    def baseline():
        return pf.main_rules(), pf.enabled(), Path("/etc/hosts").read_bytes(), Path("/etc/pf.conf").read_bytes()

    def deadline(*_):
        raise RuntimeError("headless guest deadline exceeded")

    original = baseline()
    control, target = "198.18.0.81", "198.18.0.82"
    assigned = {a for row in probe.interfaces().values() for a in row["inet"]}
    assert assigned.isdisjoint({control, target})
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/private/tmp")))
        stack.enter_context(util.StateLock(path=str(root / "browser.lock"), timeout=3))
        root.chmod(0o711)
        profile = root / "guest"
        profile.mkdir(mode=0o700)
        os.chown(profile, user.pw_uid, user.pw_gid)
        for addr in (control, target):
            subprocess.run([paths.IFCONFIG, "lo0", "alias", addr + "/32"], check=True, timeout=3)
            stack.callback(subprocess.run, [paths.IFCONFIG, "lo0", "-alias", addr], check=True, timeout=3)
            assert addr in probe.interfaces()["lo0"]["inet"] and probe.route_interface(addr) == "lo0"

        def receiver(address, step=None):
            server = stack.enter_context(Receiver(address, step))
            thread = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
            thread.start()
            stack.callback(server.shutdown)
            return server

        site = receiver(control)
        endpoints = {step: receiver(target, step) for step in ("before", "blocked", "after")}
        assert len({s.server_port for s in endpoints.values()}) == 3
        # Force a second protected 5-tuple even when Chrome happened to
        # close all its connects before the isolation switch.
        replay = receiver(target, "replay")
        old = stack.enter_context(socket.socket())
        old.bind((control, 0))
        old.settimeout(.65)
        token = pf.acquire_token(None)
        stack.callback(pf.release_token, token)
        stack.callback(pf.drop_claude_table)
        stack.callback(pf.flush)
        stack.callback(signal.alarm, 0)
        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(135)

        def install(block, retired=None):
            # No off-machine traffic in the browser fixture, including any
            # unsolicited browser startup request. Keep the tested lo0 path
            # identical to production, including the order of ng_claude.
            rules = pfrules.render(cfg, 0, user.pw_gid, dns_block=True, isolate=block)
            rules = pfrules.with_retired(rules, retired or [])
            deny = 'block drop out quick on ! lo0 all label "ng_guest_only"\n'
            index = rules.index('pass out quick on lo0')
            text = rules[:index] + deny + rules[index:]
            pf.load(text)
            if block:
                pf.set_claude_table([target])
            else:
                pf.drop_claude_table()
            pfrules.verify_retired(pf.anchor_rules(), retired or [])
            fp = pfrules.fingerprint(pf.anchor_rules())
            assert pf.integrity(fp, isolate=block, addresses=[target] if block else None)["complete"]

        install(False)
        args = [str(chrome), "--headless=new", "--incognito", "--no-first-run", "--no-default-browser-check",
                "--disable-background-networking", "--disable-sync", "--disable-component-update",
                "--disable-extensions", "--disable-default-apps", "--disable-quic", "--no-proxy-server",
                "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
                "--disable-features=HttpsUpgrades,HttpsFirstModeV2,HttpsFirstModeIncognito",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE " + control + ", EXCLUDE " + target,
                "--user-data-dir=" + str(profile / "profile"), "http://%s:%s/" % (control, site.server_port)]
        env = {"HOME": str(profile), "CFFIXED_USER_HOME": str(profile), "TMPDIR": str(profile) + "/",
               "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "USER": user.pw_name, "LOGNAME": user.pw_name}
        child = subprocess.Popen(args, cwd=profile, env=env, user=user.pw_uid, group=user.pw_gid,
                                 extra_groups=(), start_new_session=True, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(close_browser, child)
        identity, page_id = None, None
        for step, endpoint in endpoints.items():
            blocked = step == "blocked"
            retired = []
            if step == "after":
                # A cancelled fetch does not necessarily cancel a queued
                # TCP open. Require the same pre-release gate as production.
                isolated = dict(killswitch=True, claude_block=True, direct=False, iso_unverified=False,
                                iso_identity="guest", iso_tun="utun1", iso_binding="test", iso_addresses=[target])
                retired = probe.handoff_tcp(isolated)
                assert retired is not None, "guest TCP queue view could not be verified"
                assert not endpoints["blocked"].accepted and not endpoints["blocked"].hits
                frozen = [r for r in retired if r[3] == endpoints["blocked"].server_port]
                print("Pre-release exact denies: %d, including %d pending opens" % (len(retired), len(frozen)))
                retired.append([control, old.getsockname()[1], target, replay.server_port])
            if step != "before":
                install(blocked, retired)
            count = pf.packet_count("ng_claude") if blocked else 0
            assert not endpoint.accepted
            site.commands.put((step, "http://%s:%d/probe/%s" % (target, endpoint.server_port, step)))
            until = time.monotonic() + (50 if step == "before" else 16)
            while True:
                assert child.poll() is None, "Chrome exited prematurely"
                try:
                    report = site.reports.get(timeout=.2)
                    break
                except Empty:
                    if time.monotonic() >= until:
                        raise RuntimeError("missing browser result for %s, loads=%d, next=%d, accepted=%d, target=%d"
                                           % (step, site.hits.count("/"), site.hits.count("/next/" + step),
                                              len(endpoint.accepted), len(endpoint.hits)))
            assert len(report) == 3 and report[:2] == [step, "unreachable" if blocked else "ok"]
            assert re.fullmatch("[0-9a-f]{32}", report[2])
            row = procs.current(child.pid)
            assert row and row["uid"] == user.pw_uid and row["start"]
            # A path alias is acceptable only for the very same executable.
            assert os.path.samefile(row["path"], chrome), (
                "Unexpected browser executable: " + Path(row["path"]).name)
            current = (row["pid"], row["start"])
            if identity is None:
                identity, page_id = current, report[2]
            assert current == identity and report[2] == page_id and site.hits.count("/") == 1
            assert child.poll() is None
            if blocked:
                assert pf.packet_count("ng_claude") > count
                assert not endpoint.accepted and not endpoint.hits
                print("PASS Chrome fresh TCP denied by ng_claude, zero accepts, control page and draft survived")
            else:
                assert endpoint.accepted and endpoint.hits == ["/probe/" + step]
                print("PASS Chrome %s: real target and control HTTP, same PID and page" % step)
        label = "ng_retired_%d" % (len(retired) - 1)
        baseline_packets = pf.packet_count(label)
        try:
            old.connect((target, replay.server_port))
        except OSError:
            pass
        else:
            raise AssertionError("retired test tuple reached server")
        assert pf.packet_count(label) > baseline_packets and not replay.accepted and not replay.hits
        with socket.socket() as fresh:
            fresh.settimeout(2)
            fresh.bind((control, 0))
            fresh.connect((target, replay.server_port))
            fresh.sendall(b"GET /probe/replay HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n")
            assert b"200 OK" in fresh.recv(2048)
        time.sleep(1.25)
        assert replay.hits == ["/probe/replay"] and len(replay.accepted) == 1
        print("PASS retired TCP denied, same target and port accessible to a new socket")
        retired = endpoints["blocked"]
        print("Chrome retired endpoint after release: accepts=%d, HTTP=%d" %
              (len(retired.accepted), len(retired.hits)))
        assert not retired.accepted and not retired.hits
        assert site.hits.count("/") == 1
    assert not pf.anchor_rules().strip() and baseline() == original
    print("PASS guest browser cleanup and firewall baseline")


if __name__ == "__main__":
    main()
