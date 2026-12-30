"""Logged-out, same-exit Desktop smoke test. Never a release or deployment gate."""
import contextlib
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import pwd
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netguard import claude, freeze, launcher, paths, probes, procs

BUNDLE = Path('/Applications/Claude.app')
CORE = Path('/Applications/FlClash.app/Contents')
ROOT = Path('/Library/NetGuard')
NG = str(ROOT / 'bin/netguard')
LOOP = '127.0.0.1'
PRIMARY = {'claude.ai', 'www.claude.ai', 'app.claude.ai', 'api.claude.ai', 'api.anthropic.com'}
TRACE = 'www.cloudflare.com'
STAGE = 'guest check'


def require(ok, step):
    if not ok:
        sys.exit('FAIL ' + step)


def mark(step):
    global STAGE
    STAGE = step
    print('VM', step, flush=True)


def wait(predicate, seconds, step):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = predicate()
        if result:
            return result
        time.sleep(.1)
    sys.exit('FAIL ' + step)


def private_run(args, timeout=40):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, timeout=timeout)


class Target(socketserver.StreamRequestHandler):
    """Guest-only upstream. No TLS termination, no arbitrary destinations, no payload logs."""
    rbufsize = 0

    def handle(self):
        self.connection.settimeout(8)
        try:
            first = self.rfile.readline(512).split()
            if len(first) != 3 or first[0] != b'CONNECT' or not first[1].endswith(b':443'):
                return
            host = first[1][:-4].decode('ascii').lower()
            if self.server.offline.is_set() or host not in (*claude.DOMAINS, TRACE):
                return
            for _ in range(32):
                if self.rfile.readline(2048) == b'\r\n':
                    break
            else:
                return
            addr = socket.gethostbyname(host)
            if not ipaddress.ip_address(addr).is_global:
                return
            with socket.create_connection((addr, 443), timeout=8) as out:
                self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
                totals = [0, 0]
                while True:
                    incoming = select.select([self.connection, out], [], [], 15)[0]
                    if not incoming:
                        return
                    for src in incoming:
                        chunk = src.recv(32768)
                        if not chunk or self.server.offline.is_set():
                            return
                        dst = out if src is self.connection else self.connection
                        dst.sendall(chunk)
                        totals[int(src is out)] += len(chunk)
                        if min(totals) > 0:
                            self.server.confirmed.add(host)
        except (OSError, UnicodeError):
            return


class Upstream(socketserver.ThreadingTCPServer):
    daemon_threads = True


class Core:
    def __init__(self, channel):
        self.channel = channel
        self.seq = 0

    def read(self, size):
        buf = bytearray()
        while len(buf) < size:
            part = self.channel.recv(size - len(buf))
            if not part:
                raise EOFError
            buf.extend(part)
        return buf

    def call(self, method, args=None):
        self.seq += 1
        key = str(self.seq)
        data = json.dumps({'id': key, 'method': method, 'arguments': args or {}}).encode()
        self.channel.sendall(struct.pack('<I', len(data)) + data)
        while True:
            size, = struct.unpack('<I', self.read(4))
            require(0 < size <= 16 * 1024 * 1024, 'IPC frame')
            response = json.loads(self.read(size))
            if response.get('id') == key:
                require(not response.get('error') and not response.get('file'), method)
                return response.get('result')


@contextlib.contextmanager
def flclash(tmp, upstream):
    home = Path(tmp) / 'core'
    shutil.copytree(CORE / 'Frameworks/App.framework/Resources/flutter_assets/assets/data', home)
    with socket.socket() as reserved:
        reserved.bind((LOOP, 0))
        port = reserved.getsockname()[1]
    # Generate only an ephemeral loopback profile. No system proxy, TUN, subscription or user data.
    (home / 'config.yaml').write_text(
        f'mixed-port: {port}\nmode: global\nallow-lan: false\nfind-process-mode: always\n'
        'log-level: warning\nipv6: false\nproxies:\n  - name: guest\n    type: http\n'
        f'    server: {LOOP}\n    port: {upstream.server_address[1]}\n')
    with socket.socket(socket.AF_UNIX) as server:
        path = str(Path(tmp) / 'ipc')
        server.bind(path)
        server.listen(1)
        server.settimeout(12)
        p = subprocess.Popen([str(CORE / 'MacOS/FlClashCore'), path], cwd=tmp, env={'HOME': tmp},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            channel, _ = server.accept()
            with channel:
                channel.settimeout(12)
                core = Core(channel)
                core.call('core.init', {'home-dir': str(home), 'version': 0})
                core.call('config.setup', {'selected-map': {'GLOBAL': 'guest'}, 'options': {}})
                core.call('listener.start')
                yield core, port, p.pid
        finally:
            if p.poll() is None:
                p.terminate()
            p.wait(timeout=10)


def desktop():
    return [row for row in procs.snapshot() if row['uid'] == os.getuid()
            and row['path'].startswith(str(BUNDLE) + '/')]


def user_cpu(pid):
    # Darwin <sys/resource.h> rusage_info_v0: UUID followed by ten uint64 fields.
    # A user-time increase requires the main process to run in user space again.
    data = (ctypes.c_uint64 * 12)()
    usage = ctypes.CDLL('/usr/lib/libproc.dylib').proc_pid_rusage
    usage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    usage.restype = ctypes.c_int
    require(usage(pid, 0, ctypes.byref(data)) == 0, 'read Desktop task time')
    return data[2]


def hold_desktop(app, tmp, upstream):
    """Real signed app and process manager, simulated grant. No new network request."""
    require(os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted' and not ROOT.exists()
            and os.geteuid() != 0 and upstream.offline.is_set(), 'isolated guest only')
    mark('signed Desktop process hold with the guest listener offline')
    launcher.verify_signature(BUNDLE, False)
    original = procs.current(app.pid)
    require(original and original['path'] == str(BUNDLE / 'Contents/MacOS/Claude')
            and original['ppid'] == os.getpid() and original['start']
            and original['uid'] == original['ruid'] == os.getuid()
            and procs.stopped_if_same(original) is False, 'original signed Desktop identity')
    # Scope both the signal inventory and journal to our logged-out VM launch.
    engine = claude.Engine({'claude_app_paths': [str(BUNDLE)]}, snapshot=desktop)
    hold = freeze.Hold(engine)
    with tempfile.TemporaryDirectory(dir=tmp) as work, patch.object(paths, 'STATE', str(Path(work) / 'state.json')):
        try:
            mark('pause signed desktop process tree')
            count = hold.hold()
            require(count > 0 and hold.pending() and procs.stopped_if_same(original) is True,
                    'original Desktop did not stop')
            mark('refuse missing authorization')
            denied = []
            def deny():
                denied.append(True)
                return False
            try:
                hold.resume(deny)
            except freeze.Error as exc:
                require(denied == [True] and str(exc) == '没有有效的恢复授权', 'wrong refusal reason')
            else:
                require(False, 'resumed without fixture authorization')
            time.sleep(.3)
            require(procs.stopped_if_same(original) is True and hold.pending(), 'premature Desktop resume')
            mark('continue the original signed desktop process tree')
            before = user_cpu(app.pid)
            def allowed():
                return app.poll() is None and upstream.offline.is_set()

            require(hold.resume(allowed) > 0 and not hold.pending(), 'Desktop resume journal')
            wait(lambda: procs.stopped_if_same(original) is False and user_cpu(app.pid) > before,
                 10, 'original Desktop did not run after resume')
            require(app.poll() is None and procs.current(app.pid) == original, 'Desktop identity changed')
            print('PASS signed Desktop hold: authorization refusal, same PID and start time, user CPU advanced')
        finally:
            if hold.pending():
                hold.terminate()  # Never leave a stopped fixture behind on a failed assertion.


def app_owns(port, pid, source):
    # Confirm the client end of this exact socket independently of proxy-reported metadata.
    rows = private_run(['/usr/sbin/lsof', '-nP', '-a', '-iTCP:' + str(port), '-sTCP:ESTABLISHED', '-Fpn'])
    owners = {str(r['pid']) for r in desktop()}
    current, client, server = '', False, False
    for line in rows.stdout.decode('utf8', 'replace').splitlines():
        if line.startswith('p'):
            current = line[1:]
        if current in owners and line == f'n{LOOP}:{source}->{LOOP}:{port}':
            client = True
        if current == str(pid) and line == f'n{LOOP}:{port}->{LOOP}:{source}':
            server = True
    return rows.returncode == 0 and client and server


def online():
    check = private_run(['/usr/bin/curl', '-q', '-fsS', '--max-time', '12',
                         'https://www.apple.com/library/test/success.html'])
    require(check.returncode == 0 and b'Success' in check.stdout, 'ordinary HTTPS')


def verify_clean_handoff(app):
    """Keep a real, logged-out Desktop alive across two independent samplers.

    This no-TUN guest is a *negative* live path. Exercise the separate
    healthy handoff on a synthetic enrolled route with the real process
    inventory. The live installed daemon below must reject its own path.
    """
    import hashlib
    import unittest
    from netguard import config, recovery, service, state, strict
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tests'))
    from fakes import make_service
    require(not ROOT.exists() and os.geteuid() != 0 and app.poll() is None, 'clean guest expected')
    original = procs.current(app.pid)
    require(original and procs.stopped_if_same(original) is False, 'Desktop missing before restart')
    before_cpu = user_cpu(app.pid)
    case = unittest.TestCase()
    try:
        target = config.DEFAULTS['bypass_probe_targets'][0]  # fixture, never contacted
        svc, _, probe, clock, kills, _ = make_service(
            case, whitelist=[target], proxy_down='block', exit_check='claude', require_claudeguard=False,
            require_global_mode=True, claude_cleanup='full', claude_app_paths=[str(BUNDLE)])
        probe.egress_ip = probe.claude_ip = probe.cg['ip'] = target
        svc.engine = claude.Engine(svc.cfg, snapshot=desktop)
        config.save(svc.cfg)
        svc.reload_config()
        svc.enable(out=lambda *_: None)
        svc.tick()
        strict.enroll(svc, hashlib.sha256(target.encode('ascii')).hexdigest())
        svc.cleanup_claude()
        prior = state.read_with_grant()[2]
        require(prior and svc.engine.status()['main_running'], 'initial logged-out guest inventory')
        svc.set_cleanup('desktop', out=lambda *_: None)
        nxt = service.Service(probes=probe, pf=svc.pf, clock=clock, sleeper=clock.advance,
                              notifier=lambda *_: None, killer=svc._killer,
                              engine=claude.Engine(config.load(), snapshot=desktop))
        recovery.restart(nxt)
        clock.advance(4)
        nxt.tick()
        nxt.cleanup_claude()
        fresh = state.read_with_grant()[2]
        require(fresh and fresh['config'] != prior['config'] and fresh['verified'] > prior['verified']
                and strict.target(nxt.cfg) == target and nxt.engine.status()['main_running']
                and nxt.engine.status()['policy'] == 'desktop' and not kills, 'warm sampler handoff')
    finally:
        case.doCleanups()
    wait(lambda: procs.stopped_if_same(original) is False and user_cpu(app.pid) > before_cpu,
         12, 'Desktop failed to continue after sampler restart')
    require(app.poll() is None and procs.current(app.pid) == original, 'Desktop replaced by restart')
    print('PASS signed Desktop identity and CPU, warm sampler with simulated healthy exit and PF', flush=True)


def exercise(core, port, pid, upstream, tmp):
    mark('mixed-port HTTPS trace through the selected loopback hop')
    proxy = f'http://{LOOP}:{port}'
    request = ['/usr/bin/curl', '-q', '-fsS', '--max-time', '15', '--proxy', proxy,
               '--noproxy', '', 'https://' + TRACE + '/cdn-cgi/trace']
    # Allow a cold guest listener to start. Only retry connect/transport
    # failures with no response, never a bad certificate or invalid trace.
    for attempt in range(3):
        trace = private_run(request)
        if trace.returncode == 0:
            break
        print('OBS initial proxy trace', attempt + 1, 'curl rc', trace.returncode,
              'upstream', TRACE in upstream.confirmed, flush=True)
        if trace.returncode not in (7, 28, 35, 52, 56) or trace.stdout or attempt == 2:
            break
        time.sleep(1)
    require(trace.returncode == 0, 'TLS transport over guest proxy chain')
    require(probes.parse_trace(trace.stdout.decode('utf8', 'replace')), 'guest trace format')
    require(TRACE in upstream.confirmed, 'bidirectional guest proxy trace')
    print('PASS real FlClash mixed port and upstream HTTPS')
    mark('official logged-out client, app-only proxy, no system settings')
    launcher.verify_signature(BUNDLE, False)
    env = {k: os.environ[k] for k in ('USER', 'HOME', 'LOGNAME', 'SHELL', 'TMPDIR', 'PATH', 'LANG') if k in os.environ}
    app = subprocess.Popen([str(BUNDLE / 'Contents/MacOS/Claude'), '--proxy-server=' + proxy],
                           env=env, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait(lambda: any(r['pid'] == app.pid for r in desktop()), 10, 'Desktop process')
        stats = set()

        def observed():
            require(app.poll() is None, 'Desktop exited before real connection')
            snapshot = core.call('connection.list')
            for row in (snapshot.get('connections') or []):
                stats.add('connection')
                meta = row.get('metadata') or {}
                name = meta.get('host', '').lower()
                if name not in PRIMARY or str(meta.get('destinationPort')) != '443':
                    continue
                stats.add('primary')
                chain = row.get('chains') or []
                require('guest' in chain and 'DIRECT' not in chain, 'unexpected chain')
                if not (row.get('upload') and row.get('download') and name in upstream.confirmed):
                    continue
                stats.add('both-directions')
                if app_owns(port, pid, meta.get('sourcePort')):
                    return True
            return False

        try:
            wait(observed, 40, 'app-owned bidirectional primary TLS connection')
        finally:
            print('VM evidence:', ', '.join(sorted(stats)), 'primary relay:', bool(PRIMARY & upstream.confirmed))
        print('PASS signed Desktop or helper TCP pair, FlClash chain and live upstream traffic')
        mark('interrupt only the guest mixed listener and close its connections')
        upstream.offline.set()
        core.call('listener.stop')
        core.call('connection.closeAll')
        require(private_run(request).returncode == 7, 'proxy did not refuse a new connection')
        online()
        require(app.poll() is None, 'Desktop exited before mismatch')
        print('PASS actual listener down, explicit proxy unavailable, independent HTTPS still works')
        for cycle in range(3):
            print("Testing signed desktop hold cycle", cycle + 1, flush=True)
            hold_desktop(app, tmp, upstream)
        upstream.offline.clear()
        core.call('listener.start')
        require(private_run(request).returncode == 0, 'guest proxy did not recover')
        print('PASS guest proxy HTTPS after restart')
        if os.environ.get('GITHUB_REF') == 'refs/heads/codex/recovery-20261230':
            mark('warm healthy sampler handoff with signed Desktop and a simulated path')
            verify_clean_handoff(app)
        mark('real daemon, unverified launch refusal, forced non-whitelisted egress')
        require(private_run(['sudo', 'bash', 'install.sh', '--ci', '--no-app'], 120).returncode == 0, 'install')
        # No GUARD overrides, no artificial grant. With a nonmatching documentation address
        # the next real ordinary egress observation must trigger a lockdown.
        require(app.poll() is None, 'app still live before mismatch')
        t0 = time.monotonic()
        require(private_run(['sudo', NG, 'whitelist', 'add', '203.0.113.10']).returncode == 0, 'negative fixture')

        def locked():
            if not (ROOT / 'state.json').exists():
                return False
            state = json.loads((ROOT / 'state.json').read_text())
            guard = state.get('guard', {})
            return (state.get('claude_block') and guard.get('lockdown') and 'egress' in guard['reason_codes']
                    and state.get('flow_grant') is None)

        try:
            wait(locked, 20, 'egress-triggered lockdown')
        except SystemExit:
            if (ROOT / 'state.json').exists():
                state = json.loads((ROOT / 'state.json').read_bytes())
                guard = state.get('guard', {})
                measured = guard.get('observations', {}).get('egress')
                print('VM evidence: ordinary measured', bool(measured), 'isolated', bool(state.get('claude_block')),
                      'check error', bool(guard.get('check_error')), 'Desktop running', app.poll() is None)
            raise
        wait(lambda: app.poll() is not None and not desktop(), 5, 'Desktop process tree still running')
        require(app.returncode == -9, 'enforced Desktop termination')
        elapsed = time.monotonic() - t0
        require(elapsed <= 15, 'delayed mismatch lockdown')
        print('PASS mismatch to Desktop tree exit in %.2fs, main SIGKILL, grant absent' % elapsed)
        refused = private_run([NG, 'launch', 'desktop'])
        require(refused.returncode == 2 and '拒绝放行'.encode() in refused.stderr, 'unverified launch gate')
        require(not desktop(), 'unexpected relaunch')
        require(private_run(['sudo', NG, 'release']).returncode != 0 and locked(), 'unsafe release')
        print('PASS protected launch refused, unsafe unlock refused')
        if os.environ.get('GITHUB_REF') == 'refs/heads/codex/recovery-20261230':
            mark('real daemon restart under an unsafe exit must retain the existing lockdown')
            def daemon_pid():
                info = private_run(['sudo', '/bin/launchctl', 'print', 'system/com.netguard.daemon'])
                for line in info.stdout.splitlines():
                    if line.strip().startswith(b'pid = '):
                        return int(line.split()[-1])
            old_daemon = daemon_pid()
            require(old_daemon and locked(), 'live isolated daemon')
            require(private_run(['sudo', NG, 'cleanup', 'desktop']).returncode == 0, 'narrow cleanup')
            require(json.loads((ROOT / 'config.json').read_text())['claude_cleanup'] == 'desktop',
                    'wrong cleanup policy')
            restart = time.time()
            require(private_run(['sudo', '/bin/launchctl', 'kickstart', '-k',
                                 'system/com.netguard.daemon']).returncode == 0, 'restart')
            def sampled():
                require(locked(), 'restart cleared the existing lock')
                if not (ROOT / 'status.json').exists():
                    return False
                s = json.loads((ROOT / 'status.json').read_bytes())
                return (s['updated_at'] > restart and s['guard']['lockdown'] and not s['flow_authorized']
                        and s['claude']['policy'] == 'desktop')
            wait(sampled, 45, 'fresh locked status from replacement daemon')
            current = daemon_pid()
            require(current and current != old_daemon and locked(), 'daemon handoff identity')
            print('PASS replacement launchd daemon published fresh locked status, no grant, cleanup desktop')
        # Relaunch the signed client while locked. The daemon must act even outside the launcher.
        start = time.monotonic()
        retry = subprocess.Popen([str(BUNDLE / 'Contents/MacOS/Claude'), '--proxy-server=' + proxy],
                                 env=env, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            require(retry.wait(timeout=3) == -9, 'relaunch termination')
            wait(lambda: not desktop(), 3, 'relaunch helpers')
            require(locked(), 'lock lost after relaunch')
            print('PASS locked Desktop relaunch SIGKILL and helpers gone in %.2fs' % (time.monotonic() - start))
        finally:
            if retry.poll() is None:
                retry.kill()
                retry.wait(timeout=5)
    finally:
        if app.poll() is None:
            app.terminate()
            app.wait(timeout=10)


def main():
    require(sys.platform == 'darwin' and os.geteuid() != 0 and pwd.getpwuid(os.getuid()).pw_name == 'runner'
            and os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
            and os.environ.get('GITHUB_EVENT_NAME') == 'push'
            and os.environ.get('GITHUB_REF') in (
                'refs/heads/test/macos-pf-ne-20261217',
                'refs/heads/codex/clock-acceptance-20261229',
                'refs/heads/codex/recovery-20261230',
                'refs/heads/codex/session-reliability-20261228',
                'refs/heads/codex/single-egress-hold-20261226',
                'refs/heads/codex/single-egress-session-20261226',
                'refs/heads/codex/single-egress-compatible-20261223')
            and os.environ.get('GITHUB_RUN_ID') and not ROOT.exists() and not desktop(), STAGE)
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp, Upstream((LOOP, 0), Target) as server:
        server.confirmed = set()
        server.offline = threading.Event()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        mark('FlClash Core IPC')
        with flclash(tmp, server) as (core, port, pid):
            exercise(core, port, pid, server, tmp)
        server.shutdown()
    online()
    print('PASS unrelated HTTPS, guest only. Independent exit and TUN loss: NOT TESTED.')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # No arguments, paths or exception strings. Report only repository
        # source locations and errno, including errors wrapped during cleanup.
        cause = error
        for _ in range(4):
            if not cause:
                break
            tb = cause.__traceback__
            while tb:
                name = Path(tb.tb_frame.f_code.co_filename).name
                if name in ('desktop.py', 'freeze.py', 'procs.py', 'claude.py'):
                    print('VM location', name, tb.tb_lineno, type(cause).__name__,
                          cause.errno if isinstance(cause, OSError) else None)
                tb = tb.tb_next
            cause = cause.__cause__ or cause.__context__
        sys.exit('FAIL %s (%s)' % (STAGE, type(error).__name__))
