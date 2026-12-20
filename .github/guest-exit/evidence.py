"""Evaluate only the disposable Mac's outbound packet metadata. Never print packet data."""
from collections import Counter
import ipaddress
import os
import re
import time

PHYSICAL = re.compile(r'\b(?:en|bridge)\d+\b')
TUN = re.compile(r'\butun\d+\b')
APP = re.compile(r'\bproc(?:ess)?\s+Claude\b', re.I)
OUT = re.compile(r'\bout(?:bound)?\b', re.I)
DNS = re.compile(r'\.53:.*\b(?:claude(?:\.usercontent)?|anthropic)\.(?:ai|com)\.', re.I)
TARGET = re.compile(r' > ([\da-f:.]+)(?:%\w+)?\.(\d+):', re.I)
QUESTION = re.compile(r'\b(A|AAAA|HTTPS|SVCB|TYPE65)\?\s+(\S+)', re.I)


def dns_detail(line, first_app):
    # Fixed labels only. The capture proves a sender, not the initiating client.
    match = QUESTION.search(line)
    kind, host = (match[1].upper(), match[2].lower().rstrip('.')) if match else ('unknown', '')
    group = {'claude.ai': 'primary', 'api.claude.ai': 'api', 'api.anthropic.com': 'api',
             'desktop-app-updates.anthropic.com': 'updater', 'events.anthropic.com': 'events',
             'statsig.anthropic.com': 'metrics'}.get(host, 'other')
    fault = ('stall-entered' if os.path.exists('stall-entered') else
             'stall-armed' if os.path.exists('stall') else 'no-stall')
    age = ('before-app-traffic' if first_app is None else
           'app+%ds' % (int(max(0, time.monotonic() - first_app)) // 5 * 5))
    return group, kind, fault, age


def category(line, networks):
    match = TARGET.search(line)
    if not match:
        return 'unknown'
    try:
        addr = ipaddress.ip_address(match[1])
    except ValueError:
        return 'unknown'
    scope = ('vendor' if any(addr in n for n in networks) else
             'multicast' if addr.is_multicast else 'public' if addr.is_global else 'local')
    proto = ('udp' if 'UDP' in line or match[2] in ('53', '5353') else 'syn' if 'Flags [S]' in line
             else 'close' if re.search(r'Flags \[[RF]', line) else
             'payload' if re.search(r'length [1-9]', line) else 'other')
    port = match[2] if match[2] in ('53', '443', '80', '5353') else 'misc'
    return '%s-v%d-%s-%s' % (scope, addr.version, proto, port)


class Evidence:
    def __init__(self, networks=()):
        self.networks = tuple(ipaddress.ip_network(n) for n in networks)
        self.phase = 'baseline'
        self.counts = Counter()
        self.direct_control = self.tun_app = self.physical_app = 0
        self.dns = self.daemon_dns = self.dns_control = 0
        self.unknown = 0
        self.loopback = self.tun_control = 0
        self.relaunch_traffic = 0
        self.first_app = None
        self.questions = Counter()

    def observe(self, line):
        if not OUT.search(line):
            return
        physical = PHYSICAL.search(line)
        if physical and re.search(r'\bproc(?:ess)?\s+curl\b', line) and '.443:' in line:
            self.direct_control += 1
        if TUN.search(line) and re.search(r'\bproc(?:ess)?\s+curl\b', line) and '.443:' in line:
            self.tun_control += 1
        if APP.search(line):
            if self.first_app is None:
                self.first_app = time.monotonic()
            if self.phase == 'locked-relaunch' and ('Flags [S]' in line or 'UDP' in line
                                                     or re.search(r'length [1-9]', line)):
                self.relaunch_traffic += 1
            if physical:
                self.physical_app += 1
                self.counts[self.phase, 'app', category(line, self.networks)] += 1
            elif TUN.search(line):
                self.tun_app += 1
            elif re.search(r'\blo0\b', line):
                self.loopback += 1
            else:
                self.unknown += 1
        if physical and '.53:' in line:
            if 'www.apple.com.' in line:
                self.dns_control += 1
            if DNS.search(line):
                self.dns += 1
                origin = next((name for name in ('dig', 'mDNSResponder', 'Claude', 'FlClashCore')
                               if re.search(r'\bproc(?:ess)?\s+' + name + r'\b', line)), 'unknown')
                self.counts[self.phase, 'dns', origin] += 1
                if origin == 'dig':
                    self.daemon_dns += 1
                self.questions[(self.phase, origin, *dns_detail(line, self.first_app))] += 1

    def report(self):
        for key, count in sorted(self.counts.items()):
            print('OBS physical', *key, count, flush=True)
        for key, count in sorted(self.questions.items()):
            print('OBS physical DNS detail', *key, count, flush=True)
        print('OBS desktop_loopback=%d tun_https_control=%d' % (self.loopback, self.tun_control), flush=True)
        print('OBS locked_relaunch_network_attempts=%d' % self.relaunch_traffic, flush=True)
        print('OBS packets control=%d desktop_tun=%d desktop_physical=%d unknown=%d '
              'dns_control=%d vendor_dns=%d dig_vendor_dns=%d' %
              (self.direct_control, self.tun_app, self.physical_app, self.unknown,
               self.dns_control, self.dns, self.daemon_dns), flush=True)
        return self.valid()

    def valid(self, explicit=False):
        traffic = self.loopback and self.tun_control if explicit else self.tun_app
        return self.direct_control and traffic and self.dns_control and not (
            self.physical_app or self.unknown or self.dns or self.relaunch_traffic)
