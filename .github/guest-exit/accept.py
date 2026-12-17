"""Only run from the independent exit CI workflow, with no deployment capability."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'macos/ci'))
import desktop as d


def trace(host, port=None):
    args = ['/usr/bin/curl', '-q', '-4', '-sS', '--max-time', '12', '--retry', '1']
    if port:
        args += ['--noproxy', '', '--proxy', 'http://127.0.0.1:%d' % port]
    else:
        args += ['--noproxy', '*']
    r = d.private_run(args + ['https://' + host + '/cdn-cgi/trace'])
    ip = d.probes.parse_trace(r.stdout.decode('utf8', 'ignore'))
    d.require(r.returncode == 0 and ip and ipaddress.ip_address(ip).is_global,
              'HTTPS trace %s, curl rc %d' % (host, r.returncode))
    return ip


def main():
    d.require(sys.platform == 'darwin' and os.getuid() != 0 and os.environ.get('GITHUB_ACTIONS') == 'true'
              and os.environ.get('GUEST_HOSTING') == 'github-hosted' and not d.ROOT.exists() and
              os.environ.get('GITHUB_REF') == 'refs/heads/test/macos-pf-ne-20261217', 'guest only')
    info = json.loads(Path('ready').read_text())
    via = info['port']
    baseline = trace(d.TRACE)
    external = trace(d.TRACE, via)
    d.require(external != baseline, 'same egress')
    print('PASS separate public IPv4 addresses verified with HTTPS', flush=True)
    d.require(trace('claude.ai', via) == external, 'Claude trace different from exit')
    print('PASS independent Claude trace matches the new exit', flush=True)
    deny = d.private_run(['/usr/bin/curl', '-q', '--max-time', '4', '--noproxy', '', '--proxy',
                          'http://127.0.0.1:%d' % via, '-sS', 'https://example.invalid/'])
    d.require(deny.returncode != 0 and b'403' in deny.stderr, 'unexpected destination accepted')
    print('PASS off-list destination rejected by exit', flush=True)


if __name__ == '__main__':
    main()
