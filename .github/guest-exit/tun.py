"""Isolated test of the real FlClash TUN, pf rules and logged-out Claude Desktop."""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import desktop as d
from evidence import Evidence
from netguard import config, direct, events, paths, policy, quick

MAC = Path(d.__file__).resolve().parents[1]
SUDO = ['/usr/bin/sudo', '-n']
ADMIN = SUDO + ['/usr/bin/python3', '-IB', '-c']
PROBE = d.probes.Probes(config.validate({}))
HOME = Path.home() / 'Library/Application Support/com.follow.clash'
OUTAGE = Path('outage')
JITTER = Path('jitter')
STALL = Path('stall')
HOLD_REVIEW = Path('hold-review')
AWAIT_STALL = Path('await-stall')
STALL_ENTERED = Path('stall-entered')
WATCH_CONNECT = Path('watch-connect')
CONNECT_SEEN = Path('connect-seen')
MODE = os.environ.get('GUEST_MODE')


def isolated():
    return (sys.platform == 'darwin' and os.getuid() > 0 and pwd.getpwuid(os.getuid()).pw_name == 'runner'
            and os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('GUEST_HOSTING') == 'github-hosted'
            and os.environ.get('RUNNER_OS') == 'macOS' and os.environ.get('GITHUB_EVENT_NAME') == 'push'
            and os.environ.get('GITHUB_REPOSITORY') == 'fenghualu-bb/netguard'
            and os.environ.get('GITHUB_REF') == 'refs/heads/test/macos-pf-ne-20261217'
            and os.environ.get('GITHUB_RUN_ID') and MODE in ('strict', 'continuity') and os.uname().machine == 'x86_64'
            and Path.cwd() == Path(os.environ['RUNNER_TEMP']).resolve() / 'pair'
            and not d.ROOT.exists() and not HOME.exists() and not d.desktop() and not PROBE.find_core()
            and not PROBE.tun_interface() and not any(p.exists() for p in
                (OUTAGE, JITTER, STALL, HOLD_REVIEW, AWAIT_STALL, STALL_ENTERED, WATCH_CONNECT, CONNECT_SEEN)))


def fingerprints():
    return [hashlib.sha256(Path(path).read_bytes()).digest() for path in ('/etc/hosts', '/etc/pf.conf')]


@contextlib.contextmanager
def monitor():
    # Capture only inside a disposable runner, stream metadata to counters, never persist a pcap.
    wrapper = """
import sys, signal, subprocess
p = subprocess.Popen(['/usr/sbin/tcpdump','-i','pktap,all','-k','INPD','-nn','-l','-B','2048','-s','384',
                      '--immediate-mode','tcp or udp'], stdin=subprocess.DEVNULL)
try:
    sys.stdin.buffer.read(1)
finally:
    p.send_signal(signal.SIGINT)
    sys.exit(p.wait(timeout=6))
"""
    evidence = Evidence(config.ANTHROPIC_V4 + config.ANTHROPIC_V6)
    p = subprocess.Popen(ADMIN + [wrapper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def observe():
        for line in p.stdout:
            evidence.observe(line.decode('utf-8', 'replace'))

    reader = threading.Thread(target=observe, daemon=True)
    reader.start()
    try:
        time.sleep(2)
        d.require(p.poll() is None, 'packet observer failed to start')
        # A freshly spawned PKTAP can attach after the first short transfer.
        # Generate both positive controls twice, before the TUN starts. Any
        # failed request, missing control, or dropped packet still fails.
        for _ in range(2):
            d.online()
            d.require(d.private_run(['/usr/bin/dig', '+short', '+tries=1', '+time=3', 'www.apple.com']).returncode == 0,
                      'DNS control failed')
        d.wait(lambda: evidence.direct_control and evidence.dns_control, 4, 'physical HTTPS and DNS controls')
        print('PASS outbound packet and DNS positive controls', flush=True)
        yield evidence
    finally:
        p.stdin.close()
        p.wait(timeout=10)
        reader.join(timeout=3)
        loss = re.search(rb'(\d+) packets? dropped by kernel', p.stderr.read())
        evidence.clean_capture = (p.returncode == 0 and not reader.is_alive() and loss and int(loss[1]) == 0)
        evidence.report()
        print('OBS completed capture without kernel drops', bool(evidence.clean_capture),
              'rc', p.returncode, 'drops', int(loss[1]) if loss else -1, 'finished', not reader.is_alive(), flush=True)


def profile(info):
    with socket.socket() as reserved:
        reserved.bind((d.LOOP, 0))
        port = reserved.getsockname()[1]
    peer, = info['transport']
    network = ipaddress.ip_network(peer)
    d.require(network.version == 4 and network.prefixlen == 32 and network.is_global, 'peer exclusion')
    d.require(type(info['port']) is int and 1024 <= info['port'] <= 65535, 'guest port')
    # The control connection is already up. Only its single peer is excluded to prevent recursion.
    # All domains used by the test, including Claude's, go through the same guest HTTP CONNECT upstream.
    shutil.copytree(d.CORE / 'Frameworks/App.framework/Resources/flutter_assets/assets/data', HOME)
    (HOME / 'config.yaml').write_text(
        f'mixed-port: {port}\nmode: global\nallow-lan: false\nfind-process-mode: always\n'
        'log-level: warning\nipv6: false\nproxies:\n  - name: guest\n    type: http\n'
        f'    server: {d.LOOP}\n    port: {info["port"]}\n'
        'tun:\n  enable: true\n  stack: mixed\n  auto-route: true\n  auto-detect-interface: true\n'
        '  dns-hijack: ["any:53"]\n'
        f'  route-exclude-address: ["{network}"]\n'
        'dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n'
        '  nameserver: ["https://1.1.1.1/dns-query"]\n'
        'sniffer:\n  enable: true\n  force-dns-mapping: true\n  parse-pure-ip: true\n'
        '  override-destination: true\n  sniff:\n    TLS:\n      ports: [443]\n')
    return port


@contextlib.contextmanager
def flclash(tmp, info):
    port = profile(info)
    with socket.socket(socket.AF_UNIX) as server:
        path = str(Path(tmp) / 'ipc')
        server.bind(path)
        server.listen(1)
        server.settimeout(15)
        # Use the same uid and non-wheel gid as an authorized FlClash core. No setuid file.
        boot = ('import os,sys;os.setgid(int(sys.argv[1]));'
                'os.execve(sys.argv[2],sys.argv[2:4],{"HOME":sys.argv[4],"PATH":"/usr/bin:/bin:/usr/sbin:/sbin"})')
        p = subprocess.Popen(ADMIN + [boot, str(os.getgid()), str(d.CORE / 'MacOS/FlClashCore'), path, str(HOME)],
                             cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            channel, _ = server.accept()
            with channel:
                channel.settimeout(15)
                core = d.Core(channel)
                core.call('core.init', {'home-dir': str(HOME), 'version': 0})
                core.call('config.setup', {'selected-map': {'GLOBAL': 'guest'}, 'options': {}})
                core.call('listener.start')
                try:
                    d.wait(tunnel_up, 12, 'real authorized TUN and route')
                    d.require(PROBE.flclash_config()['mode'] == 'global', 'FlClash profile')
                    print('PASS authorized FlClash TUN with global routing', flush=True)
                    yield core, port
                finally:
                    # The continuity run ends with a deliberate, verified TUN loss.
                    if MODE == 'strict' or PROBE.tun_interface():
                        core.call('listener.stop')
        finally:
            if p.poll() is None:
                p.terminate()
            p.wait(timeout=10)


def tunnel_up():
    cores = PROBE.find_core()
    tun = PROBE.tun_interface()
    return (len(cores) == 1 and cores[0]['privileged'] and tun and tun == PROBE.route_interface())


def resolver_control(name, *, require_answer=False):
    # Query through the system resolver, not the explicitly bound NetGuard
    # probe. Unrelated control names need not use the vendor resolver.
    result = d.private_run([paths.DSCACHEUTIL, '-q', 'host', '-a', 'name', name], timeout=12)
    ips = re.findall(rb'(?m)^ip_address:\s*(\S+)', result.stdout)
    if require_answer:
        d.require(ips and result.returncode == 0, 'unrelated system DNS control failed')
    network = ipaddress.ip_network(config.DEFAULTS['tun_v4'])
    fake = bool(ips and result.returncode == 0 and b'ipv6_address:' not in result.stdout and
                all(ipaddress.ip_address(ip.decode('ascii')) in network for ip in ips))
    print('OBS system resolver returned IPv4', bool(ips), 'TUN fake-IP only', fake, flush=True)
    return fake


def vendor_port():
    result = d.private_run(['/usr/sbin/scutil', '--dns'], timeout=5)
    if result.returncode:
        return None
    for entry in re.split(rb'(?m)^resolver #\d+', result.stdout):
        if not re.search(rb'(?m)^\s*domain\s*:\s*claude\.ai\.?\s*$', entry):
            continue
        if re.findall(rb'nameserver\[\d+\]\s*:\s*(\S+)', entry) != [b'127.0.0.1']:
            return None
        match = re.search(rb'(?m)^\s*port\s*:\s*(\d+)\s*$', entry)
        if match:
            port = int(match[1])
            return port if 1024 <= port <= 65535 else None
        # Some versions omit the port in the resolver summary. Read only
        # DNS dictionaries for UUID services and require the exact scope.
        def query(command):
            r = subprocess.run(['/usr/sbin/scutil'], input=command + b'\nquit\n',
                               capture_output=True, timeout=5)
            return r.stdout if r.returncode == 0 else b''

        keys = query(b'list State:/Network/Service/.*/DNS')
        for key in re.findall(rb'State:/Network/Service/[0-9a-fA-F-]{36}/DNS\b', keys):
            data = query(b'show ' + key)
            match = re.search(rb'ServerPort\s*:\s*(\d+)\b', data)
            if (match and 1024 <= int(match[1]) <= 65535 and b'SupplementalMatchDomains :' in data
                    and re.search(rb'(?m)^\s*\d+ : claude\.ai\s*$', data)
                    and re.search(rb'(?m)^\s*0 : 127\.0\.0\.1\s*$', data)):
                return int(match[1])
    return None


def registration_lifecycle():
    """Empty guest only. Simulate abrupt exit without any cleanup callbacks."""
    d.require(not d.ROOT.exists() and not vendor_port(), 'unexpected prior DNS registration')
    code = r"""
import os, socket, sys
sys.path.insert(0, sys.argv[1])
from netguard import vendor_store
tcp = socket.socket()
tcp.bind(('127.0.0.1', 0))
tcp.listen()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(tcp.getsockname())
registration = vendor_store.register(vendor_store.DOMAINS, tcp.getsockname()[1])
sys.stdin.buffer.read(1)
os._exit(0)
"""
    with subprocess.Popen(ADMIN + [code, str(MAC)], stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as p:
        try:
            d.wait(vendor_port, 10, 'temporary resolver did not appear')
        finally:
            p.communicate(b'1', timeout=6)
    d.require(p.returncode == 0, 'resolver lifecycle guest helper failed')
    d.wait(lambda: not vendor_port(), 10, 'temporary resolver survived process exit')
    print('PASS temporary resolver removed after abrupt process exit', flush=True)


def vendor_control(capture, *, active):
    port = d.wait(vendor_port, 12, 'missing scoped loopback resolver')
    name = 'ng-check-' + os.urandom(10).hex() + '.claude.ai'
    if active:
        d.require(tunnel_up() and resolver_control(name) and tunnel_up(), 'missing vendor TUN fake IP')
    else:
        d.require(locked() and not PROBE.tun_interface(), 'expected isolated DNS control')
        # A cache miss by itself cannot distinguish NXDOMAIN from a timeout.
        result = d.private_run([paths.DSCACHEUTIL, '-q', 'host', '-a', 'name', name], timeout=12)
        d.require(result.returncode == 0 and not result.stdout.strip(), 'system resolved isolated vendor name')
        reply = d.private_run([paths.DIG, '@127.0.0.1', '-p', str(port), '+tries=1', '+time=2',
                               '+noall', '+comments', name + '.', 'A'], timeout=5)
        d.require(reply.returncode == 0 and b'status: NXDOMAIN,' in reply.stdout
                  and locked() and not PROBE.tun_interface(), 'missing local NXDOMAIN during isolation')
    d.require(not capture.dns and not capture.physical_app, 'physical vendor traffic during DNS control')
    print('PASS scoped vendor DNS', 'TUN fake IP' if active else 'isolated NXDOMAIN', flush=True)


def checked(args, label, timeout=105, data=None):
    r = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if r.returncode != 0:
        # No output from installation, DNS, state or the proxy goes into public logs.
        output = (r.stdout + r.stderr).decode('utf8', 'replace')
        keys = ('DNS', 'TUN', 'pf', '出口', '白名单', '全局', '端口', '内核', '不在', '未通过',
                '无法', '锁定', '过期', '未就绪', '拦截表', '保护状态', '拒绝放行', '主站', '签名', '未授权新连接', '重新核验',
                '探测返回码 7', '探测返回码 28', '包计数增加', '未观察到包', '自检地址未观察到', '无法读取规则计数', '活动的物理网卡', '无法判定')
        print('OBS', label, 'rc', r.returncode, 'tags', [key for key in keys if key in output], flush=True)
        if label.startswith('ordinary rotation with '):
            print('OBS guest assertion lines', re.findall(r'File "<string>", line (\d+)', output)[-3:], flush=True)
        if label == 'protected Desktop launch':
            diagnostics()
    d.require(r.returncode == 0, label)


def install(external):
    # This empty VM starts with the project's selective isolation policy. Exactly one exit.
    d.require(not d.ROOT.exists(), 'disposable install only')
    init = r"""
from pathlib import Path
import os
import sys
sys.path.insert(0, sys.argv[1])
from netguard import config, paths
root = Path(paths.CONFIG).parent
root.mkdir(mode=0o755)
root.chmod(0o755)
config.save(dict(whitelist=[sys.stdin.read().strip()], require_claudeguard=False,
                 proxy_down='direct', require_global_mode=True, exit_check='claude'))
if sys.argv[2] == 'continuity':
    for marker in (paths.CONTINUITY, root / 'vendor-dns.enabled'):
        with os.fdopen(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
            os.fchown(f.fileno(), 0, 0)
            os.fchmod(f.fileno(), 0o600)
            f.write(b'v1\n')
"""
    checked(ADMIN + [init, str(MAC), MODE], 'initialize empty VM policy', data=external.encode())
    checked(SUDO + ['/bin/bash', str(MAC / 'install.sh'), '--ci', '--no-app'], 'guest install', 120)
    checked(SUDO + [d.NG, 'enable'], 'guest enable')
    print('PASS installed and enabled NetGuard with one verified guest exit', MODE, flush=True)


def get(name):
    path = d.ROOT / (name + '.json')
    return json.loads(path.read_text()) if path.exists() else {}


def protected(external):
    info, state = get('status'), get('state')
    obs = info.get('observations') or {}
    return (info.get('phase') == 'protected' and info.get('flow_authorized') and info.get('active_killswitch') and
            info.get('whitelist') == [external] and obs.get('claude_egress') == external and
            obs.get('claude_egress_ok') and obs.get('proxy_up') and state.get('flow_grant') and
            not state.get('claude_block') and not state.get('guard', {}).get('lockdown')
            and policy.fresh(state['flow_grant']['verified'], time.time()))


def diagnostics():
    # Counts, booleans, and enum membership only. No addresses or paths.
    state, info = get('state'), get('status')
    guard = state.get('guard') or {}
    obs = guard.get('observations') or {}
    codes = ('proxy_down', 'egress', 'egress_claude', 'unverified', 'anthropic_moved', 'core', 'tun', 'killswitch')
    tags = ('快速核验', '主站', '超时', '请求全部超时', '核验超时', '出口没有有效', '路径', '配置变化', '授权变化', '过期', '复核',
            '目标路由', '没有取得唯一', '检测页', '核验出错', '连接', '发布前', '不一致', '响应不完整',
            '路由通知', '代理身份', '未按时', '未确认防护', '探测失败', '完整检查', '新授权', '运行出错',
            'TLS', '对方没有', '请求失败', '返回', '解析', '耗时过长', '断网保护')
    reason = ' '.join(guard.get('reasons', []))
    print('OBS transport alive', not Path('client.pid').exists() or
          d.private_run(['/bin/ps', '-p', Path('client.pid').read_text().strip()]).returncode == 0,
          'ordinary', bool(obs.get('egress_ok')), 'tunnel', bool(obs.get('proxy_up')), flush=True)
    print('OBS reason tags', [k for k in tags if k in reason],
          'review', bool(info.get('timeout_review_until')), 'continuity', bool(info.get('continuity_pending')),
          'recheck', info.get('timeout_recovery'), 'manual', guard.get('manual_required'), flush=True)
    print('OBS sampler', 'grant', bool(state.get('flow_grant')), 'blocked', bool(state.get('claude_block')),
          'resampling', state.get('resampling') is True,
          'codes', [k for k in codes if k in guard.get('reason_codes', [])],
          'age', int(time.time() - guard.get('last_check', 0)), 'verified', bool(guard.get('last_verified')),
          'phase', [k for k in ('protected', 'unverified', 'degraded', 'isolated') if info.get('phase') == k],
          'findings', len(guard.get('last_findings', [])), 'error', bool(guard.get('check_error')),
          'identity', bool(obs.get('identity')), 'changed', bool(obs.get('path_changed')),
          'exit', bool(obs.get('claude_egress_ok')), 'primary', bool((state.get('direct_check') or {}).get('primary')),
          'iso DNS', bool(state.get('iso_unverified')), flush=True)
    for row in info.get('quick_checks', [])[-4:]:
        print('OBS daemon trace', int(row.get('ms', 0)), int(row.get('timeouts', 0)), int(row.get('attempts', 0)),
              'review_ms', int(row.get('review_ms', 0)),
              [k for k in ('matched', 'confirmed', 'unverified', 'proxy_down', 'full_check',
                           'reviewing', 'reverified') if k == row.get('outcome')],
              [int((row.get('stages') or {}).get(k, -1)) for k in
               ('resolve_ms', 'connect_ms', 'tls_ms', 'first_byte_ms')], flush=True)


def locked():
    state = get('state')
    return (state.get('killswitch') and state.get('claude_block') and
            state.get('guard', {}).get('lockdown') and state.get('flow_grant') is None)


def desktop_flow(core, port):
    owners = {str(r['pid']) for r in d.desktop()}
    if not owners:
        return False
    for row in core.call('connection.list').get('connections') or []:
        meta = row.get('metadata') or {}
        if (meta.get('host', '').lower() not in d.PRIMARY or str(meta.get('destinationPort')) != '443'
                or meta.get('network', '').lower() != 'tcp' or not (row.get('upload') and row.get('download'))):
            continue
        source = str(meta.get('sourcePort'))
        if not source.isdecimal() or not 0 < int(source) < 65536:
            continue
        if meta.get('sourceIP') != d.LOOP:
            continue
        # The root-owned core and Desktop must own opposite ends of this exact TCP connection.
        r = d.private_run(SUDO + ['/usr/sbin/lsof', '-nP', '-a', '-iTCP:' + source, '-sTCP:ESTABLISHED', '-Fpn'])
        cores = PROBE.find_core()
        d.require(len(cores) == 1 and cores[0]['privileged'], 'lost privileged FlClash')
        owner, client, peer = '', False, False
        for line in r.stdout.decode('utf8', 'replace').splitlines():
            if line.startswith('p'):
                owner = line[1:]
            if owner in owners and line == f'n{d.LOOP}:{source}->{d.LOOP}:{port}':
                client = True
            if owner == str(cores[0]['pid']) and line == f'n{d.LOOP}:{port}->{d.LOOP}:{source}':
                peer = True
        if client and peer and r.returncode == 0:
            chains = row.get('chains') or []
            d.require('guest' in chains and 'DIRECT' not in chains, 'Desktop unexpected upstream')
            return True
    return False


def launch(core, port, external):
    d.wait(lambda: protected(external), 40, 'protected state with current grant')
    checked(SUDO + [d.NG, 'verify'], 'full NetGuard verification')
    checked([d.NG, 'launch', 'desktop'], 'protected Desktop launch')
    try:
        d.wait(lambda: desktop_flow(core, port), 35, 'Desktop socket in the authenticated proxy chain')
    except SystemExit:
        print('OBS owners at socket check', len(desktop_instance()), flush=True)
        raise
    d.require(protected(external), 'lost protected state during Desktop use')
    print('PASS verified launch and app-owned bidirectional Claude TLS flow on guest chain', flush=True)


def counter(label=b'ng_anthropic'):
    result = d.private_run(SUDO + ['/sbin/pfctl', '-a', paths.ANCHOR, '-s', 'labels'])
    counts = [int(line.split()[2]) for line in result.stdout.splitlines() if line.startswith(label + b' ')]
    d.require(result.returncode == 0 and counts, 'pf counters')
    return sum(counts)


def canaries(ip):
    # Use the guest-only, previously verified real service address. No application payload.
    for typ in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        before = counter()
        with socket.socket(socket.AF_INET, typ) as sock:
            sock.settimeout(2)
            if typ == socket.SOCK_STREAM:
                d.require(sock.connect_ex((ip, 443)) != 0, 'unexpected TCP connection')
            else:
                with contextlib.suppress(OSError):
                    sock.sendto(b'\0', (ip, 443))
        d.require(counter() > before, 'missing pf deny counter for ' + ('TCP' if typ == socket.SOCK_STREAM else 'UDP'))
    print('PASS physical TCP and UDP/443 denied with independent pf counter increases', flush=True)


def assert_isolation(start, seconds):
    d.wait(lambda: locked() and not d.desktop(), seconds, 'isolation and process tree exit')
    duration = time.monotonic() - start
    d.require(duration <= seconds, 'late isolation')
    print('PASS isolation, revoked grant and Desktop tree gone after %.2fs' % duration, flush=True)
    d.mark('confirm locked launch refusal')
    rejected = d.private_run([d.NG, 'launch', 'desktop'])
    d.require(rejected.returncode == 2 and '拒绝放行'.encode() in rejected.stderr and not d.desktop(), 'launch allowed')
    try:
        d.launcher.Gate(True)
    except d.launcher.Refused:
        pass
    else:
        d.require(False, 'CLI launch authorized while isolated')
    d.mark('confirm explicit refusal to unlock during outage')
    response = d.private_run(SUDO + [d.NG, 'release'], 125)
    message = (response.stdout + response.stderr).decode('utf8', 'replace')
    refusal = any(t in message for t in ('保持隔离', '保持锁定', '拒绝解锁', '拒绝解除'))
    print('OBS release rc=%d refusal=%s locked=%s busy=%s' %
          (response.returncode, refusal, locked(), '等待状态锁超时' in message), flush=True)
    d.require(response.returncode == 1 and refusal and locked(), 'no confirmed refusal of unsafe unlock')
    print('PASS relaunch and unsafe release both refused', flush=True)


def locked_relaunch(port, capture):
    """Directly run the signed executable outside the launcher, without login or credentials."""
    d.require(locked() and not d.desktop(), 'relaunch requires isolation')
    d.launcher.verify_signature(d.BUNDLE, False)
    env = {k: os.environ[k] for k in ('USER', 'HOME', 'LOGNAME', 'SHELL', 'TMPDIR', 'PATH', 'LANG')
           if k in os.environ}
    capture.phase = 'locked-relaunch'
    start = time.monotonic()
    retry = subprocess.Popen([str(d.BUNDLE / 'Contents/MacOS/Claude'), '--proxy-server=http://127.0.0.1:%d' % port],
                             cwd='/tmp', stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env=env)
    try:
        d.require(retry.wait(timeout=3) == -9, 'direct relaunch was not terminated by SIGKILL')
        d.wait(lambda: not d.desktop(), 3, 'direct relaunch left Desktop helpers')
        elapsed = time.monotonic() - start
        d.require(elapsed <= 3, 'delayed enforcement on direct relaunch')
        for _ in range(12):
            d.require(locked() and not d.desktop(), 'relaunch left a process or grant')
            time.sleep(.1)
        d.require(not capture.relaunch_traffic, 'network attempt on locked relaunch')
        print('PASS direct signed Desktop relaunch SIGKILL, no helpers, no grant in %.2fs' % elapsed, flush=True)
    finally:
        if retry.poll() is None:
            retry.kill()
            retry.wait(timeout=5)
        capture.phase = 'locked'


def guest_allowlist(external, *, restore=False):
    # Keep the one independent proxy and its real HTTPS answers. Change
    # only which single address this disposable machine accepts. Never send
    # the address as an argument, publish it, or allow the physical exit.
    swap = r"""
import ipaddress, sys
sys.path.insert(0, sys.argv[1])
from netguard import config, util
ip = ipaddress.ip_address(sys.stdin.read().strip())
assert ip.version == 4 and ip.is_global
old, new = str(ip), '203.0.113.10'
if sys.argv[2] == 'restore':
    old, new = new, old
with util.StateLock():
    cfg = config.load()
    assert cfg['whitelist'] == [old] and cfg['exit_check'] == 'claude'
    config.save(dict(cfg, whitelist=[new]))
"""
    checked(ADMIN + [swap, str(MAC), 'restore' if restore else 'mismatch'],
            'guest single-address allowlist transition', data=external.encode())


def ordinary_rotation_test(external, capture, *, stall_second=False):
    """Inject only the ordinary observation. Keep the signed app, pf, DNS, TUN and Claude HTTPS live."""
    label = 'ordinary rotation with ' + ('a stalled second Claude trace' if stall_second else 'two matching traces')
    d.mark('simulate ' + label)
    capture.phase = 'ordinary-rotation-stall' if stall_second else 'ordinary-rotation'
    owners = desktop_instance()
    d.require(MODE == 'continuity' and len(owners) == 1 and owners[0][1], 'no Desktop before rotation')
    before, key = review_baseline(external, owners)
    d.require(before['guard']['observations']['egress'] == external, 'missing ordinary baseline')
    # The paired Linux VM has one public exit. Replace the result of exactly
    # one successful ordinary trace in a single serialized tick. Do not edit
    # the installed daemon, its files, the proxy profile or the allowlist.
    rotation = r"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, '/Library/NetGuard/lib')
from netguard import config, continuity, direct, paths, policy, probes, service, state
stall = sys.argv[1] == 'stall'
expected = sys.stdin.read().strip()
rotated = '192.0.2.17'
cfg = config.load()
assert cfg['whitelist'] == [expected] and continuity.enabled(cfg)
assert not config.ip_in_whitelist(rotated, cfg['whitelist'])

class Rotation(probes.Probes):
    def bound_exit(self, url, tun, **kwargs):
        assert not self.calls and url == cfg['check_url']
        ordinary = super().bound_exit(url, tun, **kwargs)
        assert ordinary == expected
        self.calls.append('ordinary')
        return rotated

    def quick_trace(self, url, tun, deadline, stop, **kwargs):
        assert url == cfg['claude_check_url'] and kwargs.get('continuity') is True
        assert state.read_with_grant()[2] is None
        info = json.loads(Path(paths.STATUS).read_text())
        assert info['observations']['ordinary_review'] == 'pending' and not info['flow_authorized']
        assert info['phase'] == 'unverified' and info['active_killswitch']
        inject = stall and self.calls == ['ordinary', 'claude']
        if inject:
            # Use the paired guest relay's timing barrier. TLS and the
            # resulting timeout both come from the real second request.
            for name in ('hold-review', 'await-stall', 'stall'):
                Path(name).touch(exist_ok=False)
        try:
            sample = super().quick_trace(url, tun, deadline, stop, **kwargs)
            if inject:
                assert Path('stall-entered').exists() and not sample.ip and sample.inconclusive
                assert sample.reason == '超时'
            else:
                assert sample.ip == expected
        finally:
            if inject:
                for name in ('stall', 'hold-review', 'await-stall', 'stall-entered'):
                    Path(name).unlink(missing_ok=True)
        assert state.read_with_grant()[2] is None
        self.calls.append('claude')
        return sample

# Read back the real atomic writes in this process while tick holds StateLock.
# The daemon may start its next sample as soon as tick returns.
commit, records = state.commit, []
def observe_commit(*args, **kwargs):
    result = commit(*args, **kwargs)
    records.append(state.read_with_grant())
    return result
state.commit = observe_commit
probe = Rotation(cfg)
probe.calls = []
svc = service.Service(cfg=cfg, probes=probe)
svc.tick()
assert probe.calls == ['ordinary', 'claude', 'claude']
assert all(not issued for _, _, issued in records[:-1])
st, guard, grant = records[-1]
obs = guard['observations']
assert obs['egress'] == rotated and not obs['egress_ok'] and obs['egress_checked']
assert obs['ordinary_policy'] == 'confirm_claude' and not guard['lockdown'] and not st['claude_block']
assert direct.recovered(st['direct_check'], obs) and svc.integrity(st)['complete'] and svc.token_live()
assert grant == policy.flow_grant(st, guard, cfg, svc._cfg_stamp, time.time())
if stall:
    assert not grant and guard['last_verified'] == 0
    assert obs['ordinary_review'] == 'pending' and obs['continuity_pending']
else:
    assert obs['ordinary_review'] == 'verified' and obs['claude_egress'] == obs['claude_confirmation'] == expected
    assert grant and grant['verified'] == obs['checked_at']
"""
    checked(ADMIN + [rotation, 'stall' if stall_second else 'match'], label, data=external.encode())

    def restored():
        original_desktop(owners)
        state = get('state')
        guard = state['guard']
        d.require(guard['triggers'] == before['guard']['triggers'] and not guard['lockdown']
                  and not state['claude_block'] and state['rules_fp'] == before['rules_fp'],
                  'unexpected lock or changed rules on ordinary rotation')
        obs = guard['observations']
        grant = state.get('flow_grant')
        return (grant and obs.get('egress') == external and direct.path_key(obs) == key
                and grant['verified'] > before['flow_grant']['verified']
                and get('status')['guard']['last_verified'] == grant['verified'] and protected(external))

    d.wait(restored, 35, 'daemon did not renew a normal grant after rotation')
    d.online()
    print('PASS simulated', label, 'grant withheld during review, same Desktop PID and start time, '
          'renewed grant and unchanged rules', flush=True)


def offlist_test(port, external, capture):
    d.mark('revoke guest permission for the current real independent exit')
    capture.phase = 'off-list'
    before, _ = baseline_path()
    d.require(len(desktop_instance()) == 1 and protected(external), 'no protected app before mismatch')
    start = time.monotonic()
    guest_allowlist(external)
    assert_isolation(start, 20)
    state = get('state')
    guard = state['guard']
    d.require(guard['manual_required'] and guard['triggers'] == before['guard']['triggers'] + 1
              and 'egress_claude' in guard['reason_codes'] and 'egress' not in guard['reason_codes']
              and tunnel_up(), 'missing manual Claude-exit lock on a live TUN')

    def enforced():
        info = get('status')
        d.require(locked() and not d.desktop(), 'lost off-list lock')
        return (info['phase'] == 'isolated' and info['active_killswitch'] and info['desktop_continuity']
                and not info['flow_authorized'] and info['whitelist'] == ['203.0.113.10']
                and info['claude']['count'] == 0 and info['claude']['checked_at'] >= guard['since']
                and info['observations'].get('egress') == external
                and info['observations'].get('egress_ok') is False)

    d.wait(enforced, 40, 'no live off-list exit proof or process inventory')
    # Monitor a full later daemon round in addition to the negative controls.
    WATCH_CONNECT.touch(exist_ok=False)
    after = int(time.time())
    try:
        d.online()
        target = PROBE.claude_target(config.DEFAULTS['claude_check_url'])
        d.require(target and target[2] in get('state')['iso_addresses'], 'missing isolated TUN target')
        count = counter(b'ng_claude')
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(2)
            d.require(sock.connect_ex((target[2], 443)) != 0, 'off-list TUN connection succeeded')
        d.require(counter(b'ng_claude') > count, 'missing TUN deny counter')
        locked_relaunch(port, capture)
        d.wait(lambda: enforced() and get('status')['observations']['checked_at'] > after,
               35, 'no fresh off-list daemon round')
        d.require(WATCH_CONNECT.exists() and not CONNECT_SEEN.exists(), 'claude.ai CONNECT after off-list exit')
        print('PASS no new claude.ai CONNECT during a full off-list check and direct relaunch', flush=True)
    finally:
        WATCH_CONNECT.unlink(missing_ok=True)
        CONNECT_SEEN.unlink(missing_ok=True)
    d.require(locked() and tunnel_up(), 'lost off-list lock or proxy')
    print('PASS real independent exit off the guest allowlist, TUN denied by pf, ordinary HTTPS up', flush=True)
    capture.phase = 'off-list-recovery'
    guest_allowlist(external, restore=True)
    d.require(locked() and get('state')['guard']['manual_required'], 'automatic off-list unlock')
    recover(external)
    d.require(not d.desktop(), 'recovery unexpectedly opened Desktop')
    print('PASS original guest allowlist restored and full manual release gate passed', flush=True)


def recover(external, *, auto=False):
    triggers = get('state')['guard']['triggers']
    d.wait(tunnel_up, 15, 'TUN did not return')
    if not auto and not protected(external):
        # Removing the relay fault does not finish the daemon's asynchronous
        # post-outage DNS check. Verify the locked state until it is ready,
        # then invoke the real release gate exactly once.
        def ready_to_check():
            state = get('state')
            guard = state['guard']
            obs = guard.get('observations') or {}
            d.require(guard['triggers'] == triggers and state['claude_block'] and
                      guard['lockdown'] and not state.get('flow_grant') and not d.desktop(),
                      'lost isolation while awaiting post-fault checks')
            return (policy.verified(obs, time.time()) and not guard['last_findings'] and
                    obs.get('claude_egress') == external and direct.recovered(state.get('direct_check'), obs))

        try:
            d.wait(ready_to_check, 65, 'relay recovery still awaiting exit or DNS')
        except SystemExit:
            diagnostics()
            raise
        checked(SUDO + [d.NG, 'release'], 'verified recovery')

    def recovered():
        state = get('state')
        if state['guard']['triggers'] != triggers:
            codes = set(state['guard'].get('reason_codes', []))
            print('OBS repeated lock after recovery',
                  sorted(codes.intersection({'unverified', 'proxy_down', 'egress_claude', 'killswitch'})), flush=True)
            diagnostics()
            d.require(False, 'repeated lock after recovery')
        if auto and not state.get('claude_block'):
            check = state.get('direct_check') or {}
            d.require(check.get('primary') is True and check.get('path_key') and not check.get('moved'),
                      'post-outage DNS missing before automatic release')
        return protected(external)

    try:
        d.wait(recovered, 40, 'new post-fault grant')
    except SystemExit:
        diagnostics()
        raise
    if auto:
        print('PASS automatic recovery after fresh path-bound DNS without a manual unlock', flush=True)
    d.online()
    print('PASS fresh protected state after verified recovery', flush=True)


def desktop_instance():
    return [(row['pid'], row['start']) for row in d.desktop()
            if row['path'] == str(d.BUNDLE / 'Contents/MacOS/Claude')]


def original_desktop(owners):
    """A transient second executable is not a restart. It must also disappear."""
    observed = desktop_instance()
    if observed == owners:
        return
    d.require(len(owners) == 1 and owners[0] in observed, 'original Desktop exited or restarted')
    # Poll throughout the extra process lifetime, not just at the end. A
    # replacement cannot qualify even if it is the only remaining instance.
    def alone():
        rows = desktop_instance()
        d.require(owners[0] in rows, 'lost original Desktop while checking additional processes')
        return rows == owners

    d.wait(alone, 2, 'second Desktop instance persisted')
    print('PASS transient second executable gone, original PID and start time unchanged', flush=True)


def delay_test(external, capture):
    d.mark('compare two sequential timeouts with overlapping TUN traces')
    capture.phase = 'jitter'
    url = config.DEFAULTS['claude_check_url']
    probe = d.probes.Probes(config.validate(dict(whitelist=[external])))
    tun = probe.tun_interface()
    d.require(tun and tun == probe.route_interface(), 'no TUN for delay control')
    original = get('state')['guard']['triggers']
    before = get('state')['flow_grant']['verified']
    owners = desktop_instance()
    d.require(len(owners) == 1 and owners[0][1], 'no unique Desktop instance before delay')
    delayed_at = time.time()
    JITTER.touch(exist_ok=False)
    try:
        # Same real host, verified certificate, same FlClash core and exit.
        # Reproduce the previous decision without executing a second guard.
        for _ in range(2):
            d.require(probe.claude_egress(url, max_time=2) is None and
                      probe.why.get('claude') == '超时', 'old deadline did not time out')
        print('PASS delay control: both previous 2s TUN attempts timed out', flush=True)
        for _ in range(3):
            results = []

            def attempt(deadline, stop):
                sample = probe.quick_trace(url, tun, deadline, stop)
                results.append(sample)
                outcome = ('expected' if sample.ip == external else 'wrong') if sample.ip else (
                    'timeout' if '超时' in sample.reason else 'changed' if sample.changed else 'missing')
                print('OBS TUN trace', outcome, 'elapsed %.2fs' % (time.monotonic() - start), flush=True)
                if outcome == 'missing':
                    print('OBS trace stages', [int((sample.stages or {}).get(k, -1)) for k in
                          ('resolve_ms', 'connect_ms', 'tls_ms', 'first_byte_ms')], flush=True)
                return sample

            start = time.monotonic()
            answer = quick.check(attempt, [external])
            elapsed = time.monotonic() - start
            if answer.ip != external:
                print('OBS delayed round', 'deadline' if '超时' in answer.reason else 'other',
                      'locked', locked(), 'duration %.2fs' % elapsed, flush=True)
            d.require(answer.ip == external and len(results) == 2 and
                      any(s.reason == '超时' for s in results), 'unconfirmed delayed exit')
            clean = protected(external)
            same = owners == desktop_instance()
            if not clean or not same or get('state')['guard']['triggers'] != original:
                diagnostics()
                print('OBS continuous protection', bool(clean), 'same Desktop', same, flush=True)
                d.require(False, 'unnecessary lock or Desktop restart')
            print('PASS slow trace verified in %.2fs, Desktop stayed protected' % elapsed, flush=True)
        def renewed():
            current = desktop_instance()
            if locked() or get('state')['guard']['triggers'] != original or owners != current:
                print('OBS lock', bool(locked()), 'owners', len(current), 'same Desktop', owners == current,
                      'trigger delta', get('state')['guard']['triggers'] - original, flush=True)
                d.require(False, 'lock or restart while awaiting full check')
            return (protected(external) and get('state')['flow_grant']['verified'] > before
                    and any(row.get('outcome') == 'confirmed' and row.get('attempts') == 3 and
                            row.get('timeouts') == 2 and
                            row.get('at', 0) >= delayed_at and
                            all(type((row.get('stages') or {}).get(k)) is int for k in
                                ('resolve_ms', 'connect_ms', 'tls_ms', 'first_byte_ms'))
                            for row in get('status').get('quick_checks', [])))
        d.wait(renewed, 25, 'fresh full grant and daemon retry during delay')
        d.require(tunnel_up(), 'lost TUN during delay')
        print('PASS daemon confirmed delayed trace with stage timings, two timeouts and a clean full grant', flush=True)
    finally:
        JITTER.unlink()
    d.online()
    d.require(protected(external), 'lost protection after delay')
    print('PASS refreshed full grant, no lock or Desktop restart during slow upstream', flush=True)


def rescue_test(external):
    # Before installing the daemon, delay only the first two real connections.
    # The third one has to verify the same HTTPS exit within the original budget.
    d.mark('restore new streams at the quick-check midpoint')
    probe = d.probes.Probes(config.validate(dict(whitelist=[external])))
    tun = probe.tun_interface()
    d.require(tun and tun == probe.route_interface(), 'no TUN for recovery control')
    samples, stats = [], {}

    def attempt(deadline, stop):
        delayed = STALL.exists()
        sample = probe.quick_trace(config.DEFAULTS['claude_check_url'], tun, deadline, stop)
        samples.append((delayed, sample))
        print('OBS guest trace', 'delayed' if delayed else 'fresh',
              'timeout' if sample.timed_out else 'matched' if sample.ip == external else
              'veto' if sample.changed else 'missing', '%.3fs' % (time.monotonic() - start),
              'setup_ms', (sample.stages or {}).get('resolve_ms', -1),
              'budget %.3fs' % (deadline - start), flush=True)
        return sample

    def midpoint():
        STALL.unlink(missing_ok=True)
        return probe.tun_interface() == tun == probe.route_interface()

    STALL.touch(exist_ok=False)
    try:
        start = time.monotonic()
        answer = quick.check(attempt, [external], rescue=True, still_valid=midpoint, stats=stats)
        elapsed = time.monotonic() - start
        print('OBS midpoint rescue', len(samples), 'samples,', sum(s.timed_out for _, s in samples),
              'transport timeouts, %.2fs' % elapsed, flush=True)
        d.require(answer.ip == external and stats.get('attempts') == len(samples) == 3 and
                  sum(1 for delayed, sample in samples if delayed and sample.timed_out) == 2 and
                  any(not delayed and sample.ip == external for delayed, sample in samples),
                  'third connection did not confirm the original exit')
        print('PASS two stalled TUN requests, third verified the same exit in %.2fs' % elapsed, flush=True)
    finally:
        STALL.unlink(missing_ok=True)


def review_baseline(external, owners):
    prior = get('state')['guard']

    def ready():
        guard = get('state')['guard']
        same = owners == desktop_instance()
        if guard['triggers'] != prior['triggers'] or not same:
            diagnostics()
            print('OBS pre-injection trigger delta', guard['triggers'] - prior['triggers'],
                  'same Desktop', same, flush=True)
            d.require(False, 'unexpected lock or Desktop change before timeout')
        return protected(external) and guard['last_verified'] > prior['last_verified']

    d.wait(ready, 35, 'stable grant before timeout injection')
    return baseline_path()


def baseline_path():
    current = get('state')
    baseline = current['guard']
    key = direct.path_key(baseline['observations'])
    d.require(key and current.get('flow_grant') and current.get('rules_fp') and
              direct.recovered(current['direct_check'], baseline['observations']) and tunnel_up(),
              'missing baseline path')
    return current, key


def await_review(current, injected, owners):
    def reviewing():
        state, info = get('state'), get('status')
        guard = state['guard']
        if guard['lockdown']:
            # The restrictive intent is persisted before the public timings.
            # Collect those timings on failure, never retry the failed assertion.
            d.wait(lambda: get('status').get('guard', {}).get('since') == guard['since'],
                   12, 'missing status after a premature lock')
        d.require(not state['claude_block'] and not guard['lockdown'] and
                  guard['triggers'] == current['guard']['triggers'] and desktop_instance() == owners,
                  'unexpected isolation or Desktop change before review')
        deadline = state.get('timeout_review_until')
        if not deadline or info.get('timeout_review_until') != deadline:
            return False  # Two separately published files.
        row = info['quick_checks'][-1]
        now = time.time()
        d.require(now < deadline <= min(now + 8, guard['last_verified'] + policy.EXIT_TTL)
                  and state.get('flow_grant') is None and info['flow_authorized'] is False
                  and info['phase'] == 'unverified' and info['active_killswitch']
                  and state['rules_fp'] == current['rules_fp'] and row['at'] >= injected
                  and row['outcome'] == 'reviewing' and row['attempts'] == row['timeouts'] == 3,
                  'missing bounded review with three timeouts and revoked grant')
        return row['at'], deadline

    result = d.wait(reviewing, 45, 'missing review after all quick probes timed out')
    require_launch_refused()
    d.require(tunnel_up(), 'lost TUN during timeout review')
    print('PASS three timeouts, no grant, launch gate refused, base rules intact', flush=True)
    return result


def require_launch_refused():
    # Read-only launch gate. Never invoke a second Desktop to test this.
    try:
        d.launcher.Gate(False)
    except d.launcher.Refused:
        pass
    else:
        d.require(False, 'Desktop launch authorized without a verified exit')


def desktop_timeout_test(external, capture):
    d.mark('keep the active Desktop instance through three timeouts and a clean review')
    capture.phase = 'desktop-timeout'
    owners = desktop_instance()
    d.require(len(owners) == 1 and owners[0][1], 'need a unique running Desktop')
    current, key = review_baseline(external, owners)
    injected = int(time.time())
    STALL.touch(exist_ok=False)
    try:
        at, deadline = await_review(current, injected, owners)
    except SystemExit:
        diagnostics()
        raise
    finally:
        STALL.unlink()
    capture.phase = 'desktop-review'

    def reverified():
        state, info = get('state'), get('status')
        guard = state['guard']
        d.require(desktop_instance() == owners and guard['triggers'] == current['guard']['triggers']
                  and not guard['lockdown'] and not state['claude_block'] and state['rules_fp'] == current['rules_fp'],
                  'Desktop exit, restart or isolation after transient timeout')
        if state.get('timeout_review_until'):
            d.require(state['timeout_review_until'] == deadline and state.get('flow_grant') is None,
                      'extended review or grant during review')
            return False
        if info.get('timeout_review_until') or info['phase'] != 'protected' or not protected(external):
            return False
        obs = guard['observations']
        d.require(any(row['at'] == at and row['outcome'] == 'reverified' and
                      row['attempts'] == row['timeouts'] == 3 for row in info['quick_checks'])
                  and direct.path_key(obs) == key and obs.get('claude_egress') == external
                  and policy.verified(obs, time.time()) and state['flow_grant']['verified'] == obs['checked_at']
                  and at <= obs['checked_at'] <= deadline
                  and state['flow_grant']['verified'] > current['guard']['last_verified'],
                  'missing fresh grant for original path and exit after review')
        return True

    try:
        d.wait(reverified, max(0, deadline - time.time()) + 2, 'review did not finish with a fresh authorization')
    except SystemExit:
        diagnostics()
        raise
    print('PASS three timeouts reverified on original TUN and exit, same Desktop PID and start time, no lock',
          flush=True)


def continuity_test(external, capture):
    d.mark('hold Claude TLS beyond the full authorization lifetime with Desktop active')
    capture.phase = 'continuity-timeout'
    owners = desktop_instance()
    d.require(len(owners) == 1 and owners[0][1], 'need a unique running Desktop')
    current, key = baseline_path()
    previous = current['flow_grant']['verified']
    samples = set()

    def snapshot():
        state, info = get('state'), get('status')
        guard = state['guard']
        original_desktop(owners)
        d.require(guard['triggers'] == current['guard']['triggers']
                  and guard['enabled'] and not guard['lockdown'] and not state['claude_block'],
                  'guard changed during continuity test')
        d.require(state['killswitch'] and info['active_killswitch'] and state['rules_fp'] == current['rules_fp'],
                  'firewall changed during continuity test')
        return state, info

    def pending():
        state, info = snapshot()
        guard, obs = info['guard'], info['observations']
        if not samples and not info.get('continuity_pending'):
            d.require(state['guard']['last_verified'] <= injected and obs.get('claude_egress_why') != '超时',
                      'unexpected success or missing first timeout revocation')
            return False  # The first full check may not have started yet.
        d.require(info.get('continuity_pending') is True and info['phase'] == 'unverified'
                  and info['flow_authorized'] is False and state.get('flow_grant') is None
                  and guard['last_verified'] == state['guard']['last_verified'] == 0
                  and policy.fresh(guard['last_check'], time.time()) and not obs.get('claude_egress')
                  and obs.get('claude_egress_why') == '超时' and direct.path_key(obs) == key,
                  'missing timeout, stale heartbeat, changed path or authorization while pending')
        if not samples:
            require_launch_refused()
            print('PASS first transport timeout revoked launch authorization without isolation', flush=True)
        samples.add(obs['checked_at'])
        return (time.monotonic() - start > max(30, policy.EXIT_TTL) and len(samples) >= 3
                and guard['last_check'] > injected + 30
                and not policy.fresh(previous, time.time()))

    # The VM relay acknowledges CONNECT and then stalls the TLS response on
    # every new claude.ai connection. Other targets and the real TUN stay up.
    STALL.touch(exist_ok=False)
    try:
        HOLD_REVIEW.touch(exist_ok=False)
        injected = int(time.time())
        start = time.monotonic()
        d.wait(pending, 55, 'Desktop continuity beyond the original grant lifetime')
        require_launch_refused()
        d.require(tunnel_up(), 'lost TUN while waiting for a fresh exit')
        print('PASS repeated full timeouts over %.1fs, no grant, launch gate refused, same Desktop and rules'
              % (time.monotonic() - start), flush=True)
    finally:
        restored = int(time.time())
        STALL.unlink()
        HOLD_REVIEW.unlink(missing_ok=True)
    capture.phase = 'continuity-recovery'

    def renewed():
        state, info = snapshot()
        grant = state.get('flow_grant')
        if not grant:
            return False
        obs = state['guard']['observations']
        d.require(policy.verified(obs, time.time()) and obs['claude_egress'] == external
                  and direct.path_key(obs) == key and direct.recovered(state['direct_check'], obs)
                  and grant['verified'] == obs['checked_at'] > previous,
                  'missing fresh authorization on the original path and exit')
        # A new state commit can briefly precede its public status.
        return (grant['verified'] >= restored and info['guard']['last_verified'] == grant['verified']
                and not info.get('continuity_pending') and protected(external))

    d.wait(renewed, 35, 'new grant after restoring the independent exit')
    print('PASS original exit reverified with a new grant and unchanged Desktop PID and start time', flush=True)


def timeout_test(external, capture):
    d.mark('stall all quick checks and the bounded review, keeping TUN and proxy up')
    capture.phase = 'timeout'
    current, key = review_baseline(external, [])
    d.require(not d.desktop(), 'need Desktop closed before timeout')
    triggers = current['guard']['triggers'] + 1
    injected = int(time.time())
    print('OBS baseline confirmed, delaying only Claude CONNECT requests', flush=True)
    STALL.touch(exist_ok=False)
    try:
        # Keep full samples viable until there really is a quick timeout.
        # The relay checks this second marker after acknowledging CONNECT,
        # so the review is stalled even if its request has already started.
        at, deadline = await_review(current, injected, [])
        HOLD_REVIEW.touch(exist_ok=False)

        def restricted():
            state = get('state')
            d.require(state.get('flow_grant') is None and not d.desktop(),
                      'grant or Desktop launch during sustained timeout')
            if state.get('timeout_review_until'):
                d.require(state['timeout_review_until'] == deadline, 'review deadline extended')
            return locked()

        d.wait(restricted, max(0, deadline - time.time()) + 2, 'review did not isolate on deadline')
        d.require(time.time() >= deadline - 2, 'review ended before the injected transport timeout')
        print('OBS lock persisted after %ds' % (time.time() - injected), flush=True)
    except SystemExit:
        diagnostics()
        raise
    finally:
        HOLD_REVIEW.unlink(missing_ok=True)
        STALL.unlink()
    guard = get('state')['guard']
    d.require(guard['triggers'] == triggers and guard['reason_codes'] == ['unverified']
              and not guard['manual_required'] and tunnel_up(), 'unexpected timeout cause')
    since = guard['since']
    capture.phase = 'timeout-recovery'
    progress = []

    def restored():
        state, info = get('state'), get('status')
        d.require(not d.desktop() and state['guard']['triggers'] == triggers,
                  'Desktop started or repeated lock during timeout recovery')
        if state['claude_block']:
            d.require(state['guard']['lockdown'] and state.get('flow_grant') is None,
                      'premature authorization during timeout recovery')
            step = info.get('timeout_recovery')
            if (info.get('phase') == 'isolated' and info.get('guard', {}).get('since') == since
                    and step is None and info.get('updated_at', 0) >= since):
                d.require(False, 'timeout recovery eligibility lost')
            if step is not None and step not in progress:
                d.require(step == len(progress) and info['phase'] == 'isolated' and
                          not info['flow_authorized'] and info['active_killswitch'], 'unsafe recovery stage')
                if step == 0:
                    row = info['quick_checks'][-1]
                    d.require(row['at'] == at and row['outcome'] == 'unverified' and
                              row['attempts'] == row['timeouts'] == 3, 'expected three timeouts')
                    print('PASS all three timed out, isolated with grant revoked', flush=True)
                else:
                    obs = info['observations']
                    d.require(policy.verified(obs, time.time()) and obs['checked_at'] >= since and
                              obs['claude_egress'] == external and direct.path_key(obs) == key,
                              'invalid first recovery sample')
                    print('PASS still isolated after one fresh matching check', flush=True)
                progress.append(step)
            return False
        check = state['direct_check']
        d.require(progress == [0, 1] and not state['guard']['lockdown'] and direct.confirmed(check)
                  and check['at'] >= since and check['path_key'] == key, 'premature or stale recovery')
        return protected(external)

    try:
        d.wait(restored, 85, 'automatic timeout recovery and fresh grant')
    except SystemExit:
        diagnostics()
        raise
    state = get('state')
    d.require(state['flow_grant']['verified'] > since and direct.path_key(state['guard']['observations']) == key
              and any(e.get('type') == 'release' and e['ts'] >= since and '超时后' in e['summary']
                      for e in events.read(10)),
              'unconfirmed post-timeout release')
    print('PASS same path and exit recovered automatically, fresh grant and no Desktop restart', flush=True)


def reconnect_guest(core, external, capture):
    # During this guest-only outage the physical connection can carry
    # Actions worker heartbeats. Do not exempt additional destinations.
    d.require(locked() and not d.desktop(), 'expected guest isolation')
    time.sleep(35 if MODE == 'continuity' else 12)
    d.require(locked() and not d.desktop(), 'lost isolation during outage')
    capture.phase = 'recovery'
    core.call('listener.start')
    recover(external, auto=True)


def idle_outage(core, external, capture):
    d.mark('verify idle guest TUN loss before the sustained timeout drill')
    core.call('listener.stop')
    d.wait(lambda: not PROBE.tun_interface() and locked(), 15, 'missing idle isolation')
    d.require('proxy_down' in get('state')['guard']['reason_codes'], 'wrong idle isolation cause')
    d.online()
    reconnect_guest(core, external, capture)


def pending_outage(core, capture):
    d.mark('interrupt the TUN during an active TLS stall after launch authorization has been revoked')
    capture.phase = 'pending-outage'
    owners = desktop_instance()
    state, key = baseline_path()
    d.require(len(owners) == 1 and owners[0][1], 'no verified session before pending outage')

    def waiting():
        original_desktop(owners)
        now, info = get('state'), get('status')
        d.require(not now['claude_block'] and not now['guard']['lockdown']
                  and now['guard']['triggers'] == state['guard']['triggers'], 'premature outage')
        return (info.get('continuity_pending') and not info['flow_authorized']
                and info['observations'].get('claude_egress_why') == '超时'
                and not now.get('flow_grant') and direct.path_key(now['guard']['observations']) == key)

    STALL.touch(exist_ok=False)
    try:
        HOLD_REVIEW.touch(exist_ok=False)
        d.wait(waiting, 30, 'no timeout before pending TUN loss')
        require_launch_refused()
        WATCH_CONNECT.touch(exist_ok=False)
        AWAIT_STALL.touch(exist_ok=False)
        d.wait(lambda: waiting() and STALL_ENTERED.exists(), 25, 'no stalled TLS response before TUN loss')
        d.require(CONNECT_SEEN.exists() and not WATCH_CONNECT.exists(), 'no positive claude.ai CONNECT control')
        d.require(tunnel_up() and waiting(), 'premature outage before relay barrier')
        start = time.monotonic()
        core.call('listener.stop')
        d.wait(lambda: not PROBE.tun_interface(), 8, 'TUN still present during pending outage')
        down = time.monotonic()
        d.wait(lambda: not d.desktop() and not get('state').get('flow_grant'), 3, 'delayed process stop during stall')
        elapsed = time.monotonic() - down
        d.require(elapsed <= 3, 'delayed pending TUN response')
        print('PASS stalled relay, process tree gone %.2fs after observed TUN loss, no grant' % elapsed, flush=True)
        assert_isolation(start, 15)
        d.require('proxy_down' in get('state')['guard']['reason_codes'], 'wrong lock during stalled TUN loss')
        d.online()
    finally:
        for marker in (AWAIT_STALL, STALL_ENTERED, HOLD_REVIEW, STALL, WATCH_CONNECT, CONNECT_SEEN):
            marker.unlink(missing_ok=True)


def exercise(core, port, trace, baseline, external, capture):
    capture.phase = 'tun-check'
    resolver_control('support.apple.com', require_answer=MODE == 'continuity')
    d.require(trace(d.TRACE) == PROBE.claude_egress(config.DEFAULTS['claude_check_url'])
              == external != baseline, 'TUN trace mismatch')
    d.require(trace(d.TRACE, port) == external, 'mixed listener mismatch')
    print('PASS ordinary, Claude and mixed-port traces all match only the independent exit', flush=True)
    answers = PROBE.resolve_public(['claude.ai'], via='doh').get('claude.ai', [])
    known = [addr for addr in answers if any(ipaddress.ip_address(addr) in ipaddress.ip_network(net)
                                            for net in config.ANTHROPIC_V4)]
    d.require(known, 'no confirmed in-range IPv4 for pf canary')
    if MODE == 'strict':
        rescue_test(external)
    else:
        registration_lifecycle()
    install(external)
    d.wait(lambda: protected(external), 40, 'initial protected grant')
    if MODE == 'continuity':
        vendor_control(capture, active=True)
        idle_outage(core, external, capture)
    capture.phase = 'healthy'
    launch(core, port, external)
    if MODE == 'continuity':
        # Cover the 50-60s system DNS activity seen in earlier runs even
        # though the fault groups now have separate real TUN loss tests.
        owners = desktop_instance()
        until = time.monotonic() + 65
        continuity_test(external, capture)
        while time.monotonic() < until:
            original_desktop(owners)
            d.require(not locked() and tunnel_up(), 'lost Desktop or TUN before DNS checkpoint')
            time.sleep(.4)
        d.require(not capture.dns and not capture.physical_app, 'physical DNS or direct packet during recovery')
        print('PASS same Desktop beyond 65s without physical Claude DNS or packets', flush=True)
    else:
        desktop_timeout_test(external, capture)
    d.mark('remove only guest FlClash listener and TUN with Desktop active')
    capture.phase = 'tun-loss'
    start = time.monotonic()
    core.call('listener.stop')
    d.wait(lambda: not PROBE.tun_interface(), 8, 'TUN still present')
    assert_isolation(start, 15)
    capture.phase = 'locked'
    d.require('proxy_down' in get('state')['guard']['reason_codes'], 'wrong isolation cause')
    d.require(get('state')['direct_check']['primary'] is False, 'pre-outage DNS proof survived')
    d.online()
    d.require(trace(d.TRACE) == baseline != external, 'non-Claude guest egress did not return to baseline')
    print('PASS unrelated HTTPS on original VM egress while Claude remains isolated', flush=True)
    canaries(known[0])
    d.require(locked(), 'lost isolation during negative controls')
    if MODE == 'continuity':
        vendor_control(capture, active=False)
        print('PASS continuity mode still isolated Desktop on real TUN loss', flush=True)
        locked_relaunch(port, capture)
        reconnect_guest(core, external, capture)
        # Exercise the longer manual-release scenario after a real active
        # TUN loss, giving the runner a heartbeat window without exceptions.
        resolver_control('developer.apple.com', require_answer=True)
        vendor_control(capture, active=True)
        launch(core, port, external)
        ordinary_rotation_test(external, capture)
        ordinary_rotation_test(external, capture, stall_second=True)
        offlist_test(port, external, capture)
        # The guest's restricted upstream carries no CI infrastructure
        # requests. Give the worker another ordinary network window while
        # testing that an idle loss still immediately isolates after release.
        idle_outage(core, external, capture)
        launch(core, port, external)
        pending_outage(core, capture)
        d.require(locked() and not d.desktop(), 'isolation lost at end of pending outage')
        return
    reconnect_guest(core, external, capture)
    launch(core, port, external)
    delay_test(external, capture)
    d.mark('repeat guest TUN outage with the same Desktop after sustained jitter')
    capture.phase = 'tun-loss-after-jitter'
    start = time.monotonic()
    core.call('listener.stop')
    d.wait(lambda: not PROBE.tun_interface(), 8, 'TUN still present after jitter')
    assert_isolation(start, 15)
    d.require('proxy_down' in get('state')['guard']['reason_codes'], 'wrong isolation cause after jitter')
    d.online()
    reconnect_guest(core, external, capture)
    launch(core, port, external)
    d.mark('cut only relay streams with TUN and local proxy still running')
    capture.phase = 'relay-loss'
    start = time.monotonic()
    OUTAGE.touch(exist_ok=False)
    try:
        r = d.private_run(['/usr/bin/curl', '-q', '--max-time', '6', '--noproxy', '*', '-fsS',
                           'https://' + d.TRACE + '/cdn-cgi/trace'])
        d.require(r.returncode != 0 and tunnel_up(), 'upstream outage not reproduced')
        assert_isolation(start, policy.EXIT_TTL + 5)
        d.require(tunnel_up(), 'TUN changed during upstream outage')
    finally:
        OUTAGE.unlink()
    capture.phase = 'relay-recovery'
    recover(external)
    idle_outage(core, external, capture)
    timeout_test(external, capture)
    checked(SUDO + [d.NG, 'verify'], 'final full verification')
    d.require(PROBE.claude_egress(config.DEFAULTS['claude_check_url']) == external and not d.desktop(), 'final state')
    print('PASS final full verification and Claude trace, Desktop stayed closed', flush=True)


def run(info, trace, baseline, external):
    d.require(isolated() and external != baseline, 'isolated CI only')
    original = fingerprints()
    try:
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, monitor() as capture:
            d.mark('FlClash TUN and independent egress')
            with flclash(tmp, info) as (core, port):
                try:
                    exercise(core, port, trace, baseline, external, capture)
                except SystemExit:
                    if (d.ROOT / 'state.json').exists():
                        diagnostics()
                        recent = events.read(8)
                        print('OBS recent triggers', sum(e.get('type') == 'trigger' for e in recent),
                              'watchdog stops', sum(e.get('type') == 'guard_stalled' for e in recent),
                              'cleanups', sum(e.get('type') == 'cleanup' for e in recent), flush=True)
                    raise
                capture.phase = 'teardown'
        d.require(capture.clean_capture and capture.valid(explicit=True), 'unverified capture or unexpected direct traffic')
        print('PASS no observed Desktop physical packet or plaintext vendor DNS during this test', flush=True)
    finally:
        d.require(original == fingerprints(), 'guest pf.conf or hosts changed')
        print('PASS guest hosts and pf.conf unchanged', flush=True)
