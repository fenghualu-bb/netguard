"""Isolated, fresh Intel guest. Exercise the real FlClash fake-IP route,
kernel TCP, authenticated local TLS fixture and production rule readback.
No remote proxy, subscription, trust-store edit or account session.
"""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch


class Peer(socketserver.StreamRequestHandler):
    rbufsize = 0

    def handle(self):
        self.connection.settimeout(6)
        # No forwarding implementation: only answer the local test protocol.
        line = self.rfile.readline(256).split()
        if len(line) != 3 or line[:2] != [b"CONNECT", b"claude.ai:443"]:
            return
        for _ in range(32):
            if self.rfile.readline(1024) == b"\r\n":
                break
        else:
            return
        self.server.opens += 1
        self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        with self.server.ctx.wrap_socket(self.connection, server_side=True) as tls:
            data = b""
            while b"\r\n\r\n" not in data:
                part = tls.recv(2048)
                if not part or len(data) > 2048:
                    return
                data += part
            if data != (b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: claude.ai\r\n"
                        b"Accept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"):
                return
            self.server.requests += 1
            body = b"ip=" + self.server.answer.encode("ascii") + b"\n"
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        self.errors += 1


def main():
    src = Path(__file__).resolve().parents[1]
    if not (__debug__ and sys.platform == "darwin" and os.geteuid() == 0 and os.uname().machine == "x86_64"
            and os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("GITHUB_RUN_ID")
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted" and os.environ.get("RUNNER_OS") == "macOS"
            and os.environ.get("GITHUB_REPOSITORY") == "fenghualu-bb/netguard"
            and os.environ.get("GITHUB_EVENT_NAME") == "push"
            and os.environ.get("GITHUB_REF") == "refs/heads/codex/recovery-20261230"
            and os.environ.get("SUDO_USER") == "runner"
            and src == Path(os.environ["GITHUB_WORKSPACE"]).resolve() / "macos"
            and not any(os.path.lexists(path) for path in ("/Library/NetGuard", "/Applications/NetGuard.app",
                        "/Library/LaunchDaemons/com.netguard.daemon.plist"))):
        raise SystemExit("Empty hosted test guest only")
    sys.path.insert(0, str(src))
    sys.path.insert(0, str(src / "ci"))
    import desktop
    from tls_fixture import pair
    from netguard import config, paths, pfrules, policy, probes, sealed, service, strict, util

    runner = pwd.getpwnam("runner")
    assert runner.pw_uid > 0 and runner.pw_gid > 0
    assert not (Path(runner.pw_dir) / "Library/Application Support/com.follow.clash").exists()
    expected = config.DEFAULTS["bypass_probe_targets"][0]  # local fixture value only
    cfg = config.validate(dict(whitelist=[expected], proxy_down="block", exit_check="claude",
                               require_claudeguard=False, require_global_mode=True))
    pr = probes.Probes(cfg)
    pf = pfrules.PF()
    assert not pr.find_core() and not pr.tun_interface() and not pf.anchor_rules().strip()
    assert sealed._system_context().cert_store_stats()["x509_ca"] > 0

    def baseline():
        return (pf.enabled(), pf.main_rules(), pr.route_interface(), pr.route_interface("192.0.2.91"),
                Path("/etc/hosts").read_bytes(), Path("/etc/pf.conf").read_bytes())

    def deadline(*_):
        raise RuntimeError("guest tunnel deadline")
    before = baseline()
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/private/tmp")))
        paths.STATE, paths.CONFIG, paths.TOKEN = [str(root / item) for item in ("state", "settings", "token")]
        paths.LOG, paths.EVENTS = str(root / "log"), str(root / "events")
        stack.enter_context(util.StateLock(path=str(root / "control.lock"), timeout=1))
        config.save(cfg)
        util.write_text(strict.path("target"), hashlib.sha256(expected.encode("ascii")).hexdigest(), mode=0o600)
        assert strict.target(cfg) == expected
        server = stack.enter_context(Server(("127.0.0.1", 0), Peer))
        server.ctx, _, context = pair(root)
        server.requests = server.opens = server.errors = 0
        server.answer = expected
        threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
        stack.callback(server.shutdown)
        home = root / "core"
        shutil.copytree(desktop.CORE / "Frameworks/App.framework/Resources/flutter_assets/assets/data", home)
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        # Scope route installation to the TUN test network and the DNS
        # address that the production verifier binds to the tunnel.
        (home / "config.yaml").write_text(
            f"mixed-port: {port}\nmode: global\nallow-lan: false\nfind-process-mode: always\n"
            "log-level: warning\nipv6: false\nproxies:\n  - name: guest\n    type: http\n"
            f"    server: 127.0.0.1\n    port: {server.server_address[1]}\n"
            "tun:\n  enable: true\n  stack: mixed\n  auto-route: true\n  auto-detect-interface: true\n"
            '  route-address: ["198.18.0.0/16", "1.1.1.1/32"]\n  dns-hijack: ["any:53"]\n'
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n"
            '  nameserver: ["127.0.0.1:9"]\n')
        srv = stack.enter_context(socket.socket(socket.AF_UNIX))
        address = str(root / "ipc")
        srv.bind(address)
        srv.listen(1)
        srv.settimeout(12)
        process = subprocess.Popen([str(desktop.CORE / "MacOS/FlClashCore"), address], cwd=root,
                                   group=runner.pw_gid, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, env={"HOME": str(home), "PATH": "/usr/bin:/bin:/sbin:/usr/sbin"})

        def stop():
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)
        stack.callback(stop)
        link = stack.enter_context(srv.accept()[0])
        link.settimeout(12)
        core = desktop.Core(link)
        core.call("core.init", {"home-dir": str(home), "version": 0})
        core.call("config.setup", {"selected-map": {"GLOBAL": "guest"}, "options": {}})
        core.call("listener.start")
        stack.callback(core.call, "listener.stop")
        tun = desktop.wait(lambda: pr.tun_interface() if pr.tun_interface() == pr.route_interface() else None,
                           10, "FlClash fixture tunnel not ready")
        assert pr.route_interface("192.0.2.91") == before[3], "unexpected change to guest default route"
        assert any(row["pid"] == process.pid and row["privileged"] for row in pr.find_core())
        print("PASS isolated FlClash TUN, original default route retained", flush=True)
        svc = service.Service(cfg=cfg, probes=pr, pf=pf)
        token = pf.acquire_token(None)
        stack.callback(pf.release_token, token)
        stack.callback(pf.drop_claude_table)
        stack.callback(pf.flush)
        stack.callback(signal.alarm, 0)
        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(70)
        svc.write_token(token)
        bound = pr.tun_binding(tun)
        obs = dict(identity=svc.inspector().identity(), tun=tun, route=tun, tun_binding=bound,
                   policy_key=policy.config_key(cfg), claude_egress=expected)
        selected = pr.claude_target(sealed.URL, continuity=True)
        assert selected and selected[0] == tun and selected[2] and bound
        dst = selected[2]
        assert pr.route_interface(dst) == tun
        restricted = pfrules.render(cfg, 0, runner.pw_gid, dns_block=True, isolate=True)
        pf.load(restricted)
        pf.set_claude_table([dst])
        original = pf.anchor_rules()
        snap = dict(killswitch=True, claude_block=True, direct=False, dns_block=True, iso_unverified=False,
                    iso_tun=tun, iso_identity=obs["identity"], iso_binding=bound, iso_addresses=[dst],
                    core_gid=runner.pw_gid, rules_fp=pfrules.fingerprint(original))
        assert svc.integrity(snap)["complete"] and svc.token_live()
        assert not svc.foreign_permits(tunnel=tun) and not svc.inspector().confirm_path(obs)
        print("PASS fake-IP resolution and PF readback on live guest tunnel", flush=True)
        for answer in (expected, "192.0.2.44", expected):
            server.answer = answer
            # Only local fixture CA and name are substituted. The production
            # DNS, TUN, socket, HTTP parser, PF rules and token are exercised.
            with patch.object(sealed, "_system_context", return_value=context()):
                result = pr.held_tun(svc, snap, dict(obs))
            assert result == answer
            assert pf.anchor_rules() == original and svc.integrity(snap)["complete"] and svc.token_live()
        assert server.requests == server.opens == 3 and server.errors == 0
        print("PASS three TLS traces over real guest TUN including a different address, PF restored each time", flush=True)
        # A pending TCP open that was never a PF state must not get through
        # when the browser barrier is removed. The local peer cannot forward.
        address = sealed._source(pr, cfg, snap, dst)
        def reserved():
            sock = stack.enter_context(socket.socket())
            sock.setsockopt(socket.IPPROTO_IP, sealed.IP_BOUND_IF, socket.if_nametoindex(tun))
            sock.bind((address, 0))
            return sock

        connecting, replay, fresh = reserved(), reserved(), reserved()
        baseline_packets = pf.packet_count("ng_claude")
        connecting.settimeout(.4)
        result = connecting.connect_ex((dst, 443))
        assert result != 0
        assert pf.packet_count("ng_claude") > baseline_packets
        assert svc.sessions.cut(snap), svc.sessions.cut_stage
        queues = pr.handoff_tcp(snap)
        assert isinstance(queues, list)
        old = [address, connecting.getsockname()[1], dst, 443]
        if old not in queues:
            # Some kernels return a synchronous final refusal. Only a
            # terminal socket error or a confirmed TCP close is equivalent.
            import errno
            assert result in (errno.ECONNRESET, errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH) or (
                connecting.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) in (errno.ECONNRESET, errno.ECONNREFUSED))
        print("TUN pending open in exact deny set:", old in queues, flush=True)
        queues.append([address, replay.getsockname()[1], dst, 443])
        normal = pfrules.render(cfg, 0, runner.pw_gid, dns_block=True)
        pf.load(pfrules.with_retired(normal, queues))
        pf.drop_claude_table()
        pfrules.verify_retired(pf.anchor_rules(), queues)
        label = "ng_retired_%d" % (len(queues) - 1)
        count = pf.packet_count(label)
        replay.settimeout(.7)
        assert replay.connect_ex((dst, 443)) != 0 and pf.packet_count(label) > count
        assert server.opens == server.requests == 3
        assert sealed._trace(fresh, dst, context()) == expected
        time.sleep(1.2)
        assert server.opens == server.requests == 4 and server.errors == 0
        print("PASS real TUN handoff kept old tuples closed and accepted a new TLS socket on the same endpoint")
    desktop.wait(lambda: not pr.tun_interface() and not pr.find_core(), 10, "guest TUN did not stop")
    assert not pf.anchor_rules().strip() and baseline() == before
    print("PASS real TUN guest cleanup, no account, routes and PF baseline restored")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        trace = error.__traceback__
        print("FAIL isolated TUN", type(error).__name__)
        while trace:
            print("at", Path(trace.tb_frame.f_code.co_filename).name, trace.tb_lineno)
            trace = trace.tb_next
        sys.exit(1)
