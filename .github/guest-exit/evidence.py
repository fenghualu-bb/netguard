"""Evaluate only the disposable Mac's outbound packet metadata. Never print packet data."""
import re

PHYSICAL = re.compile(r'\b(?:en|bridge)\d+\b')
TUN = re.compile(r'\butun\d+\b')
APP = re.compile(r'\bproc(?:ess)?\s+Claude\b', re.I)
OUT = re.compile(r'\bout(?:bound)?\b', re.I)
DNS = re.compile(r'\.53:.*\b(?:claude(?:\.usercontent)?|anthropic)\.(?:ai|com)\.', re.I)


class Evidence:
    def __init__(self):
        self.direct_control = self.tun_app = self.physical_app = 0
        self.dns = self.daemon_dns = self.dns_control = 0
        self.unknown = 0

    def observe(self, line):
        if not OUT.search(line):
            return
        physical = PHYSICAL.search(line)
        if physical and re.search(r'\bproc(?:ess)?\s+curl\b', line) and '.443:' in line:
            self.direct_control += 1
        if APP.search(line):
            if physical:
                self.physical_app += 1
            elif TUN.search(line):
                self.tun_app += 1
            elif 'lo0' not in line:
                self.unknown += 1
        if physical and '.53:' in line:
            if 'www.apple.com.' in line:
                self.dns_control += 1
            if DNS.search(line):
                self.dns += 1
                if re.search(r'\bproc(?:ess)?\s+dig\b', line):
                    self.daemon_dns += 1

    def report(self):
        print('OBS packets control=%d desktop_tun=%d desktop_physical=%d unknown=%d '
              'dns_control=%d vendor_dns=%d dig_vendor_dns=%d' %
              (self.direct_control, self.tun_app, self.physical_app, self.unknown,
               self.dns_control, self.dns, self.daemon_dns), flush=True)
        return self.direct_control and self.tun_app and self.dns_control and not (
            self.physical_app or self.unknown or self.dns)
