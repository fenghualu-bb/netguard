"""Proof of fake-IP coverage for a single isolation table refresh."""
import ipaddress
import re


def parse_answer(result, name, family, network):
    """Return a tuple for an answered question, including NODATA, or None on failure.

    dig exits successfully for several DNS errors. In particular, +short alone
    cannot distinguish a suppressed AAAA answer from a resolver failure.
    """
    if result.returncode or not isinstance(result.stdout, str):
        return None
    text = result.stdout
    status = re.findall(r"^;; ->>HEADER<<- .*?status: (\w+),", text, re.M)
    counts = re.findall(r"^;; flags: ([^;]*);\s*QUERY: 1, ANSWER: (\d+),", text, re.M)
    if status != ["NOERROR"] or len(counts) != 1:
        return None
    flags, count = counts[0]
    if "qr" not in flags.split() or "tc" in flags.split():
        return None
    questions = [row.split() for row in
                 re.findall(r"^;; QUESTION SECTION:\s*\n;([^;\n][^\n]*)", text, re.M)]
    if questions != [[name + ".", "IN", family]]:
        return None
    lines = [line.split() for line in text.splitlines() if line.strip() and not line.startswith(";")]
    if len(lines) != int(count):
        return None
    found = set()
    for fields in lines:
        if (len(fields) != 5 or fields[0].lower() != name + "." or not fields[1].isdigit()
                or fields[2:4] != ["IN", family] or "%" in fields[4]):
            return None
        try:
            addr = ipaddress.ip_address(fields[4])
        except ValueError:
            return None
        if addr not in network or addr.is_loopback or addr.is_unspecified or addr.is_multicast:
            return None
        found.add(str(addr))
    return tuple(sorted(found))


def inventory(domains, records):
    """Require a known result for every family, and a fake IP for every name.

    A-only fake-IP DNS is common. A positive A plus an explicitly empty
    AAAA answer covers that name. Count questions, never distinct addresses.
    """
    addresses = set()
    missing = []
    for name in domains:
        for family in ("A", "AAAA"):
            answers = records.get((name, family))
            if answers is None or (family == "A" and not answers):
                missing.append((name, family))
            elif answers:
                addresses.update(answers)
    return addresses, missing
