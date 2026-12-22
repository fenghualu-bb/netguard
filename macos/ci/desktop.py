"""Logged-out, same-exit Desktop smoke test. Never a release or deployment gate."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netguard import claude, launcher, probes, procs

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
            if host not in (*claude.DOMAINS, TRACE):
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
                        if not chunk:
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
    signed = launcher.verify_signature(BUNDLE, False)
    require(any(entry[0].parent.name == 'MacOS' and entry[0].name.startswith('Claude Helper')
                for entry in signed) and launcher.image_stamp(BUNDLE, False) == signed,
            'main and helper identity')
    print('PASS original Desktop main and helper version records stable across signature check')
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
        core.call('listener.stop')
        core.call('connection.closeAll')
        require(private_run(request).returncode == 7, 'proxy did not refuse a new connection')
        online()
        require(app.poll() is None, 'Desktop exited before mismatch')
        print('PASS actual listener down, explicit proxy unavailable, independent HTTPS still works')
        core.call('listener.start')
        require(private_run(request).returncode == 0, 'guest proxy did not recover')
        print('PASS guest proxy HTTPS after restart')
        mark('real daemon, negative fixture before first tick, no synthetic grant')
        # As in the rollback guest, make the mismatch present from the first
        # observation. Installing with an empty list and editing it after the
        # first tick races startup and can leave an earlier incident latched.
        plist = Path('/Library/LaunchDaemons/com.netguard.daemon.plist')
        require(not ROOT.exists() and not plist.exists(), 'dirty guest before negative fixture')
        require(private_run(['sudo', 'install', '-d', '-o', 'root', '-g', 'wheel', '-m', '755',
                             str(ROOT)]).returncode == 0, 'guest root')
        program = ("import sys; sys.path.insert(0, sys.argv[1]); from netguard import config; "
                   "config.save(config.validate({'whitelist':['203.0.113.10']}))")
        require(private_run(['sudo', '/usr/bin/python3', '-IB', '-c', program,
                             str(Path(__file__).resolve().parents[1])]).returncode == 0, 'negative fixture')
        require(app.poll() is None and not (ROOT / 'state.json').exists(), 'app live before daemon')

        timings = {}

        def checkpoint(name):
            timings.setdefault(name, round((time.monotonic() - t0) * 1000))

        def exited():
            if app.poll() is None:
                return False
            checkpoint('main')
            return True

        def locked():
            exited()
            if not (ROOT / 'state.json').exists():
                return False
            state = json.loads((ROOT / 'state.json').read_text())
            checkpoint('state')
            guard = state.get('guard', {})
            if type(guard.get('duration')) in (int, float):
                timings.setdefault('check', round(guard['duration'] * 1000))
            return (state.get('claude_block') and guard.get('lockdown') and 'egress' in guard['reason_codes']
                    and state.get('flow_grant') is None)

        # The installer waits for the daemon to publish. Observe independently,
        # starting the timer BEFORE launchctl can load the daemon, not at return.
        with ThreadPoolExecutor(max_workers=1) as pool:
            install = pool.submit(private_run, ['sudo', 'bash', 'install.sh', '--ci', '--no-app'], 120)
            t0 = time.monotonic()
            while not plist.exists():
                require(not install.done(), 'installer stopped before daemon registration')
                t0 = time.monotonic()
                time.sleep(.03)
            checkpoint('plist')
            try:
                wait(locked, 20, 'egress-triggered lockdown')
                checkpoint('lock')
                wait(lambda: exited() and not desktop(), 5, 'Desktop process tree still running')
                checkpoint('tree')
                require(app.returncode == -9, 'enforced Desktop termination')
                elapsed = time.monotonic() - t0
            finally:
                # First observations since the original pre-plist t0, except check (daemon
                # sampling duration). -1 means not observed. No raw state or daemon logs.
                print('VM mismatch ms:', ' '.join('%s=%d' % (k, timings.get(k, -1))
                      for k in ('plist', 'state', 'lock', 'main', 'tree', 'check')), flush=True)
                if (ROOT / 'state.json').exists():
                    snap = json.loads((ROOT / 'state.json').read_text())
                    guard = snap.get('guard') or {}
                    obs = guard.get('observations') or {}
                    reasons = guard.get('reason_codes') or []
                    print('VM receipt: locked=%s blocked=%s grant=%s sample=%s mismatch=%s unverified=%s exited=%s'
                          % (bool(guard.get('lockdown')), bool(snap.get('claude_block')),
                             bool(snap.get('flow_grant')), bool(obs.get('egress')), 'egress' in reasons,
                             'unverified' in reasons, app.poll() is not None), flush=True)
                else:
                    print('VM receipt: no state snapshot', flush=True)
            require(install.result().returncode == 0, 'install')
        require(elapsed <= 15, 'delayed mismatch lockdown')
        print('PASS mismatch to Desktop tree exit in %.2fs, main SIGKILL, grant absent' % elapsed)
        refused = private_run([NG, 'launch', 'desktop'])
        require(refused.returncode == 2 and '拒绝放行'.encode() in refused.stderr, 'unverified launch gate')
        require(not desktop(), 'unexpected relaunch')
        require(private_run(['sudo', NG, 'release']).returncode != 0 and locked(), 'unsafe release')
        print('PASS protected launch refused, unsafe unlock refused')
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
                'refs/heads/codex/single-egress-independent-20261222')
            and os.environ.get('GITHUB_RUN_ID') and not ROOT.exists() and not desktop(), STAGE)
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp, Upstream((LOOP, 0), Target) as server:
        server.confirmed = set()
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
        sys.exit('FAIL %s (%s)' % (STAGE, type(error).__name__))
