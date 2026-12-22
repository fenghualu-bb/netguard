"""Read the numeric TCP table produced by Darwin netstat with ONE -v.

A process name may contain whitespace. Its first word is never a PID field.
Keep the one owner column between numeric counters and the fixed numeric tail.
Never treat an effective PID or a second header as independent evidence.
"""
import re
from typing import NamedTuple


_PREFIX = "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat".split()
_NUMBER = re.compile(r"[0-9]{1,20}")
_STAT = re.compile(r"(?:[a-fA-F0-9]{1,16}|-[0-9]{1,10})")
_PID = re.compile(r"(?:0|[1-9][0-9]{0,9})")


class Connection(NamedTuple):
    family: str
    local: str
    remote: str
    pid: int
    rx: int
    tx: int


def descriptor_match(fields, expected, local, remote):
    """Consume lsof -Fpfn for one PID, restricted to established TCP sockets.

    Require one complete numeric fd record for this exact direction. Never
    take a PID from an application name or combine multiple process records.
    """
    if (type(expected) is not int or expected <= 0 or not isinstance(fields, str)
            or not fields.endswith("\n") or len(fields) > 1048576):
        return False
    lines = fields[:-1].split("\n")
    if len(lines) < 3 or len(lines) % 2 != 1 or lines[0] != "p%d" % expected:
        return False
    seen = set()
    count = 0
    name = "n127.0.0.1:%d->127.0.0.1:%d" % (local, remote)
    for fd, record in zip(lines[1::2], lines[2::2]):
        if (not re.fullmatch(r"f(?:0|[1-9][0-9]{0,9})", fd) or fd in seen
                or not re.fullmatch(r"n[^\s\x00]+->[^\s\x00]+", record)):
            return False
        seen.add(fd)
        count += record == name
    return count == 1


def _layout(header):
    if header[:12] != _PREFIX or header[12:13] not in (["pid"], ["process:pid"]):
        raise ValueError("unknown TCP inventory")
    tail = header[13:]
    if (len(tail) != len(set(tail)) or any(
            name not in {"epid", "state", "options", "gencnt", "flags", "flags1",
                         "usecnt", "rtncnt", "fltrs"} for name in tail)):
        raise ValueError("ambiguous TCP columns")
    return header[12], len(tail)


def _connection(row, layout):
    field, width = layout
    end = len(row) - width
    if (end <= 10 or not all(_NUMBER.fullmatch(v) for v in row[1:3] + row[6:10])
            or not all(_STAT.fullmatch(v) for v in row[end:])):
        raise ValueError("incomplete TCP row")
    if field == "pid":
        if end != 11:
            raise ValueError("ambiguous numeric PID")
        raw = row[10]
    else:
        name, sep, raw = " ".join(row[10:end]).rpartition(":")
        if not sep or ":" in name:
            raise ValueError("ambiguous process field")
    if not _PID.fullmatch(raw):
        raise ValueError("missing socket owner")
    return Connection(row[0], row[3], row[4], int(raw), int(row[6]), int(row[7]))


def established(table, pair=None):
    """Iterate only a single inventory. Reject conflicting copies of a tuple."""
    layout = None
    seen = set()
    for line in table.splitlines():
        row = line.split()
        if not row:
            continue
        if row[0] == "Proto":
            if layout is not None:
                raise ValueError("multiple TCP tables")
            layout = _layout(row)
            continue
        if not row[0].startswith("tcp") or (pair is not None and tuple(row[3:5]) != pair):
            continue
        if row[5:6] != ["ESTABLISHED"]:
            if pair is not None:
                raise ValueError("unconfirmed TCP state")
            continue
        if layout is None:
            raise ValueError("missing TCP header")
        key = tuple(row[3:5])
        if key in seen:
            raise ValueError("duplicate TCP tuple")
        seen.add(key)
        yield _connection(row, layout)
