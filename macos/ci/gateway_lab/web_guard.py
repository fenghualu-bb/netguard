"""Disposable hosted browser. No uplink, DevTools, CA import or account access."""
import contextlib
import http.server
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from channel import Denied, Receiver, fixture_tls
from client_session import ClientGroup, ClientScope
from lab import check_environment, require, run
from web_dispatch import experiment as sender_experiment
from web_group import exercise
from web_proxy import DENIED, PROBES, ProxyCrash, counters

LOOP = "127.0.0.1"
WORKER = b"""const run=async e => {
  if (e.data === 'offline' || e.data === 'online') {
    const port = e.data === 'offline' ? WORKER_PORT : FRESH_PORT;
    try {
      await fetch('https://192.0.2.42:' + port + '/', {method:'POST', body:'synthetic',
                                                       mode:'no-cors', credentials:'omit', cache:'no-store'});
      e.ports[0].postMessage('unexpected');
    } catch (_) {
      e.ports[0].postMessage('refused');
    }
    return;
  }
  const ticket = e.data && e.data.ticket;
  const reply=await fetch(ticket ? '/perform' : '/send',{method:'POST', body:ticket || e.data});
  e.ports[0].postMessage(reply.status);
};
self.onmessage = e => {
  const result = run(e);
  if (e.waitUntil) e.waitUntil(result);
};"""
# Strict fixed fixtures, never an upstream chosen by JavaScript.
FLOW = ("initial", "wrong", "background", "worker", "missing", "wrong-again", "restored", "held", "after-hold")


class Scenario:
    def __init__(self, a, b, tls):
        self.a, self.b = a, b
        self.site = a
        self.scope = ClientScope(ClientGroup(LOOP), tls, self.dial)
        self.delivered = []
        a.messages = self.receive
        self.seen = []
        self.actions = set()
        self.errors = []
        self.stop = threading.Event()
        self.serial = threading.Lock()

    def dial(self):
        return socket.create_connection(self.site.address, timeout=2)

    def receive(self, path, version, body):
        self.delivered.append((path, version, body))
        return "application/json", b"{}"

    def send(self, key):
        # A scripted fault injector, not a client-facing switch. A request
        # has no authority to choose a real hostname, method or payload.
        with self.serial:
            require(key == FLOW[len(self.seen)], "browser sequence")
            self.seen.append(key)
            if key in ("wrong", "wrong-again"):
                self.site = self.b
            if key in ("initial", "missing", "wrong-again", "restored"):
                self.site = self.a
                self.scope.recover()
                if key == "missing":
                    self.a.fault = "missing"
                if key == "wrong-again":
                    self.site = self.b
            if key == "held":
                self.scope.revoke(hold=True)
            counts = (len(self.a.events), len(self.b.events))
            try:
                result = self.scope.messages(secrets.token_hex(16), "/v1/messages", "2023-06-01",
                                             json.dumps({"fixture": key}).encode())
            except Denied as e:
                expected = "unverified observation" if key in ("wrong", "wrong-again", "missing") else "paused"
                require(str(e) == expected and key not in ("initial", "restored"), "incorrect browser denial")
                if expected == "paused":
                    require(counts == (len(self.a.events), len(self.b.events)), "side request while paused")
                return 403, b"paused"
            finally:
                self.a.fault = None
            require(key in ("initial", "restored") and result == ("application/json", b"{}"),
                    "unauthorized browser result")
            return 200, b"OK"

    def verify(self):
        require(not self.errors and self.seen == list(FLOW), "browser did not complete the scenario")
        need = {"complete", "socket", "upload", "beacon", "redirect", "login", "app", "api"}
        require(need.issubset(self.actions), "browser missed " + ",".join(sorted(need - self.actions)))
        require(self.b.completed == 0 and [e[2] for e in self.b.events] == ["trace"] * 2,
                "B received business or no checks")
        require(self.a.completed == 2 and len(self.a.events) == 23, "unexpected receiver count")
        require(self.delivered == [("/v1/messages", "2023-06-01", json.dumps({"fixture": key}).encode())
                                   for key in ("initial", "restored")], "unexpected body or order")
        for site in (self.a, self.b):
            for index, (cid, peer, tag) in enumerate(site.events):
                if tag == "business":
                    require(site is self.a and site.events[index-2:index] == [(cid, LOOP, "trace")] * 2,
                            "different browser connection")
                else:
                    require(tag == "trace" and peer == site.address[0], "unexpected headers or address")
        print("PASS browser controlled messages: 9 attempts, only first and fresh last delivery, "
              "A=2 B=0, held and stale submissions stayed local", flush=True)
        print("PASS background worker, service worker, beacon, upload, redirect and WebSocket checks", flush=True)
        print("PASS unverified browser CONNECT for web, API and mock login rejected locally", flush=True)

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 3

    def log_message(self, *args):
        pass

    def reply(self, code, body=b"", mime="text/plain", extra=()):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        for key, value in extra:
            self.send_header(key, value)
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        # This is the test origin only. All proxy attempts belong exclusively
        # to the separate, disposable sink.
        self.server.test.errors.append("unexpected origin CONNECT")
        self.reply(403)

    def do_GET(self):
        if self.headers.get("Host") != self.server.authority:
            return self.reply(403)
        if self.path == "/":
            return self.reply(200, self.server.html, "text/html",
                              (("Set-Cookie", "synthetic=guest; Path=/; HttpOnly; SameSite=Strict"),))
        if self.path in ("/worker.js", "/sw.js"):
            return self.reply(200, self.server.worker, "text/javascript")
        if self.path == "/redirect":
            self.server.test.actions.add("redirect")
            return self.reply(302, extra=(("Location", "https://login.example.invalid/"),))
        if self.path == "/socket" and self.headers.get("Upgrade", "").lower() == "websocket":
            self.server.test.actions.add("socket")
        self.reply(403)

    def do_POST(self):
        test = self.server.test
        # Discard every header locally. No opaque input is ever copied into
        # a diagnostic, and the only business data is a fixed test literal.
        if (self.headers.get("Host") != self.server.authority
                or self.headers.get("Origin") != "http://" + self.server.authority
                or self.headers.get("Cookie") != "synthetic=guest"
                or self.headers.get("Authorization") is not None or "Transfer-Encoding" in self.headers):
            return self.reply(403)
        length = self.headers.get_all("Content-Length", [])
        if len(length) != 1 or not length[0].isdigit() or not 1 <= int(length[0]) < 40:
            return self.reply(403)
        label = self.rfile.read(int(length[0])).decode("ascii")
        if self.path == "/finish":
            test.actions.add("complete" if label == "done" else "error")
            if label != "done":
                test.errors.append(label if label.startswith("failed-") else "unknown")
            self.reply(200)
            test.stop.set()
        elif self.path == "/send":
            self.reply(*test.send(label))
        elif self.path in ("/actions", "/perform"):
            self.reply(*self.server.sender.handle(self.path, label))
        elif self.path == "/fault":
            self.server.crash.transition(label)
            self.reply(200)
        elif self.path == "/upload" and label == "mock attachment":
            test.actions.add("upload")
            self.reply(403)
        elif self.path == "/beacon" and label == "synthetic":
            test.actions.add("beacon")
            self.reply(403)
        else:
            self.reply(403)


class Gateway(http.server.ThreadingHTTPServer):
    daemon_threads = False

    def server_bind(self):
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()
        self.authority = "%s:%d" % self.server_address
        self.server_name, self.server_port = self.server_address

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError):
            self.test.errors.append(type(sys.exc_info()[1]).__name__)
            self.test.stop.set()


def chrome_env(home):
    return dict(PATH="/usr/bin:/bin", HOME=str(home), TMPDIR=str(home), LANG="C.UTF-8",
                XDG_CONFIG_HOME=str(home / "config"), XDG_CACHE_HOME=str(home / "cache"),
                XDG_RUNTIME_DIR=str(home / "runtime"))


def launch(user, home, port, proxy):
    # Keep the browser sandbox and ordinary TLS checks. No remote debugging.
    args = ["/usr/bin/google-chrome", "--headless=new", "--no-first-run",
            "--disable-sync", "--disable-default-apps", "--disable-background-networking",
            "--disable-component-update", "--disable-breakpad", "--no-default-browser-check",
            "--password-store=basic", "--user-data-dir=" + str(home / "profile"),
            "--proxy-server=http://127.0.0.1:%d" % proxy, "--disable-dev-shm-usage",
            "http://127.0.0.1:%d/" % port]
    return subprocess.Popen(args, cwd=home, env=chrome_env(home), stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True, user=user.pw_uid, group=user.pw_gid, extra_groups=[])


def install_fence(uid, port, trap, stun, proxy):
    require(uid > 0 and os.getpid() == 1, "isolated browser UID")
    run(["nft", "add", "table", "inet", "browser"])
    run("nft add chain inet browser out { type filter hook output priority -75 ; policy accept ; }".split())
    for rule in (f"oifname lo ip daddr {LOOP} tcp dport {port} counter accept",
                 f"ip daddr {LOOP} tcp dport {trap} counter reject",
                 f"ip6 daddr ::1 tcp dport {trap} counter reject",
                 f"ip daddr 192.0.2.42 udp dport {stun} counter reject",
                 f"oifname lo ip daddr {LOOP} tcp dport {proxy} tcp flags & syn == syn counter accept",
                 f"oifname lo ip daddr {LOOP} tcp dport {proxy} counter accept",
                 "ip daddr 192.0.2.42 meta l4proto tcp counter reject", "counter reject"):
        run(f"nft add rule inet browser out meta skuid {uid} {rule}".split())


def count_checks():
    counts = counters()
    print("OBS browser UID kernel hits: page/v4/v6/STUN/proxy-SYN/proxy-data/fallback/other", counts, flush=True)
    require(min(counts[:6]) > 0, "browser or direct trap did not exercise policy")


def main():
    check_environment()
    require(os.getpid() == 1 and not any(k.startswith(("CLAUDE", "ANTHROPIC")) for k in os.environ),
            "isolated empty guest only")
    require(run("findmnt -n -o PROPAGATION --target /run".split()).strip() == "private", "shared mounts")
    run("mount -t tmpfs -o nodev,nosuid tmpfs /run".split())
    run("ip link set lo up".split())
    # Local simulated interface only. Both ends stay in this empty namespace.
    # The browser needs a non-loopback interface to exercise ICE collection.
    run("ip link add fixture0 type veth peer name fixture1".split())
    run("ip link set fixture0 up".split())
    run("ip link set fixture1 up".split())
    run("ip addr add 192.0.2.7/24 dev fixture0".split())
    run("ip addr add 192.0.2.42/32 dev lo".split())
    require(not run("ip route show default".split()).strip(), "unexpected route")
    user = pwd.getpwnam("runner")
    require(user.pw_uid != 0 and not any(os.path.lexists(Path(user.pw_dir) / name)
            for name in (".claude", ".claude.json", ".config/claude")), "refusing existing profile")
    with tempfile.TemporaryDirectory(dir="/run") as keys, tempfile.TemporaryDirectory(dir="/run") as directory:
        server, tls = fixture_tls(Path(keys))
        home = Path(directory)
        require(not any(home.iterdir()), "dirty browser home")
        (home / "runtime").mkdir(mode=0o700)
        for item in (home, home / "runtime"):
            os.chown(item, user.pw_uid, user.pw_gid)
        crash = ProxyCrash()
        with Receiver(server, LOOP) as a, Receiver(server, "::1") as b, socket.socket() as canary, \
                socket.socket(socket.AF_INET6) as ipv6, socket.socket(type=socket.SOCK_DGRAM) as stun, \
                Gateway((LOOP, 0), Handler) as gateway:
            canary.bind((LOOP, 0))
            canary.listen()
            trap = canary.getsockname()[1]
            ipv6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            ipv6.bind(("::1", trap))
            ipv6.listen()
            stun.bind(("192.0.2.42", 0))
            udp = stun.getsockname()[1]
            # Independent positive controls before launch. All three traps
            # must actually work and be empty before the browser starts.
            for target in (canary, ipv6):
                target.settimeout(2)
                with socket.create_connection(target.getsockname()[:2], timeout=2):
                    target.accept()[0].close()
            with socket.socket(type=socket.SOCK_DGRAM) as peer:
                stun.settimeout(2)
                peer.sendto(b"fixture", stun.getsockname())
                require(stun.recv(32) == b"fixture", "UDP control")
            traps = [canary, ipv6, stun]
            require(not select.select(traps, [], [], .1)[0], "queued control")
            gateway.test = test = Scenario(a, b, tls)
            html = (HERE / "web_fixture.html").read_text().replace("TRAP_PORT", str(trap))
            with crash.experiment(), sender_experiment(server, tls) as dispatch:
                gateway.sender = dispatch
                gateway.crash = crash
                gateway.worker = WORKER
                for label, port in zip(PROBES, crash.ports):
                    marker = label.upper() + "_PORT"
                    html = html.replace(marker, str(port))
                    gateway.worker = gateway.worker.replace(marker.encode(), str(port).encode())
                gateway.html = html.replace("STUN_PORT", str(udp)).encode()
                install_fence(user.pw_uid, gateway.server_port, trap, udp, crash.port)
                thread = threading.Thread(target=gateway.serve_forever, daemon=True)
                thread.start()
                child = launch(user, home, gateway.server_port, crash.port)
                try:
                    deadline = time.monotonic() + 55
                    while not test.stop.wait(.1):
                        if child.poll() is not None or time.monotonic() >= deadline:
                            break
                    time.sleep(.5)
                    test.actions.update(set(DENIED.values()).intersection(crash.before))
                    print("OBS browser: alive", child.poll() is None, "requests", len(test.seen),
                          "events", sorted(test.actions), "errors", test.errors, flush=True)
                    require(child.poll() is None and test.stop.is_set(), "browser did not finish")
                finally:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=4)
                    gateway.shutdown()
                    thread.join(2)
                    gateway.server_close()
            test.verify()
            count_checks()
            require(not select.select(traps, [], [], .1)[0], "local bypass")
            print("PASS kernel denied live browser alternate IPv4/IPv6 ports and WebRTC STUN UDP", flush=True)
        exercise(server, tls)


if __name__ == "__main__":
    main()
