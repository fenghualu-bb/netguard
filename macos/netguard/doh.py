"""Independent, certificate-checked DoH replies on the verified tunnel only."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
from pathlib import Path
import re
import tempfile
import time

from . import direct, paths

# A successful TLS connection can serve many requests. Do not create a curl
# process (and an independent handshake) for every address family of every host.
# Keep the two groups independent so a stalled handshake cannot stall both.
BATCH = 24
MAX_BYTES = 65536
TRANSIENT = {7, 28, 35, 52, 55, 56, 92}


def records(body, name, version, networks):
    code = 1 if version == 4 else 28
    try:
        data = json.loads(body)
        if type(data["Status"]) is not int:
            return None
        question, = data["Question"]
        if (data["Status"] != 0 or data.get("TC") is not False or
                question["name"].rstrip(".").lower() != name or
                type(question["type"]) is not int or question["type"] != code):
            return None
        entries = data.get("Answer", [])
        if not isinstance(entries, list):
            return None
        found = set()
        for entry in entries:
            if type(entry["type"]) is not int:
                return None
            if entry["type"] != code:
                continue
            if not isinstance(entry["data"], str):
                return None
            addr = ipaddress.ip_address(entry["data"])
            if (addr.version != version or not addr.is_global or addr.is_multicast
                    or any(addr in net for net in networks) or "%" in str(addr)):
                return None
            found.add(str(addr))
        return found
    except (ValueError, AttributeError, TypeError, KeyError, RecursionError):
        return None


def fetch(runner, args, url, jobs):
    # With parallel curl the exit status applies to the last transfer only.
    # Match a unique, complete status record to its private file, then validate
    # the DNS question as well. Never parse a partial file on a lost transfer.
    with tempfile.TemporaryDirectory(prefix="netguard-doh-") as folder:
        targets = [Path(folder) / str(i) for i in range(len(jobs))]
        command = args + ["--parallel", "--parallel-max", str(len(jobs)),
                          "--write-out", r"%{urlnum} %{http_code} %{exitcode}\n"]
        for target, (name, version) in zip(targets, jobs):
            command.extend(["--output", str(target), url % (name, "A" if version == 4 else "AAAA")])
        response = runner(command, timeout=8)
        lines = response.stdout if isinstance(response.stdout, str) else ""
        codes = {}
        for line in lines.splitlines():
            if not re.fullmatch(r"[0-9]{1,3} [0-9]{3} [0-9]{1,3}", line):
                continue
            index, status, error = map(int, line.split())
            codes[index] = None if index in codes else (status, error)
        bodies, retry = {}, []
        for i, job in enumerate(jobs):
            code = codes.get(i)
            if not code:
                continue
            status, error = code
            if error in TRANSIENT and status == 0:
                retry.append(job)
            elif code == (200, 0):
                try:
                    with targets[i].open("rb") as stream:
                        body = stream.read(MAX_BYTES + 1)
                    if len(body) <= MAX_BYTES:
                        bodies[job] = body
                except OSError:
                    continue
        return bodies, retry


def lookup(result, cfg, runner, url, iface, host, addr, current):
    networks = [ipaddress.ip_network(cfg[k], strict=False) for k in ("tun_v4", "tun_v6")]
    args = [paths.CURL, "-q", "-fsS", "--max-time", "6", "--noproxy", "*", "--proxy", "",
            "--ipv4", "--interface", "if!" + iface, "--resolve", host + ":443:" + addr,
            "--max-filesize", str(MAX_BYTES), "-H", "accept: application/dns-json"]
    # Keep the main sites in the first batch. An outage affecting the
    # auxiliary hosts must not discard already validated main-site replies.
    jobs = [(name, v) for name in result for v in (4, 6)]
    # Only a transport failure gets one more attempt, within this refresh,
    # never a malformed/negative answer or a successful but unexpected address.
    deadline = time.monotonic() + 18
    with ThreadPoolExecutor(max_workers=2) as pool:
        for attempt in range(2):
            retry = []
            for start in range(0, len(jobs), BATCH * 2):
                if not current():
                    result.confirmed.clear()
                    return result
                if time.monotonic() + 8 > deadline:
                    return result
                chunk = jobs[start:start + BATCH * 2]
                work = [pool.submit(fetch, runner, args, url, chunk[i:i + BATCH])
                        for i in range(0, len(chunk), BATCH)]
                for task in work:
                    bodies, failed = task.result()
                    retry.extend(failed)
                    for (name, version), body in bodies.items():
                        found = records(body, name, version, networks)
                        if found is not None:
                            result.confirmed.add((name, version))
                            result[name].extend(sorted(found))
                if not current():
                    # The caller can still add denies. Never authorize, clear
                    # a finding or age out old addresses on a replaced tunnel.
                    result.confirmed.clear()
                    return result
            if not retry or attempt or direct.assess(result, cfg, 0, "doh")["moved"]:
                break
            jobs = retry
    return result
